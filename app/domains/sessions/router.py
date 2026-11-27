from typing import Annotated

from fastapi import APIRouter, Depends, Response, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from app.core.database import SessionDep
from app.core.error import ProblemException, problem_response_spec
from app.domains.federated_identities.repositories import (
    FederatedIdentityRepository,
)
from app.domains.mfa.repositories import MfaRepository
from app.domains.sessions.repositories import SessionRepository
from app.domains.sessions.schemas import (
    GoogleLoginRequest,
    LoginRequest,
    MfaLoginRequest,
    MfaLoginResponse,
    RefreshSessionRequest,
    SessionResponse,
)
from app.domains.sessions.services import SessionService
from app.domains.users.repositories import UserRepository
from app.integrations.google import GoogleTokenVerifier, get_google_verifier
from app.integrations.redis import (
    AttemptLimiter,
    MfaChallengeStore,
    TokenRevocationStore,
    get_attempt_limiter,
    get_mfa_challenge_store,
    get_token_revocation_store,
)

router = APIRouter(prefix="/sessions", tags=["Sessions"])

bearer_scheme = HTTPBearer(auto_error=False, scheme_name="bearerAuth")

TokenRevocationStoreDep = Annotated[
    TokenRevocationStore, Depends(get_token_revocation_store)
]


AttemptLimiterDep = Annotated[AttemptLimiter, Depends(get_attempt_limiter)]
MfaChallengeStoreDep = Annotated[MfaChallengeStore, Depends(get_mfa_challenge_store)]
GoogleVerifierDep = Annotated[GoogleTokenVerifier, Depends(get_google_verifier)]


def get_session_service(
    session: SessionDep,
    revocation_store: TokenRevocationStoreDep,
    attempt_limiter: AttemptLimiterDep,
    mfa_store: MfaChallengeStoreDep,
    google_verifier: GoogleVerifierDep,
) -> SessionService:
    session_repo = SessionRepository(session)
    user_repo = UserRepository(session)
    return SessionService(
        session_repository=session_repo,
        user_repository=user_repo,
        token_revocation_store=revocation_store,
        attempt_limiter=attempt_limiter,
        mfa_repository=MfaRepository(session),
        mfa_store=mfa_store,
        google_verifier=google_verifier,
        federated_repository=FederatedIdentityRepository(session),
    )


SessionServiceDep = Annotated[SessionService, Depends(get_session_service)]


@router.post(
    "",
    response_model=SessionResponse,
    status_code=status.HTTP_200_OK,
    operation_id="login",
    summary="Iniciar sesión con email y contraseña",
    description=(
        "CA1 (éxito), CA2 (contraseña incorrecta) y CA3 (email no registrado) "
        "de la historia 'Login con email y contraseña'. CA2 y CA3 devuelven la "
        "misma respuesta genérica para no revelar cuál campo es incorrecto."
    ),
    responses={
        status.HTTP_200_OK: {
            "description": (
                "Login exitoso. Devuelve access y refresh token; si la cuenta "
                "tiene 2FA devuelve `mfaRequired` y `mfaToken` (SCRUM-23)."
            ),
        },
        status.HTTP_401_UNAUTHORIZED: problem_response_spec(
            "Credenciales inválidas (email no registrado o contraseña incorrecta). "
            "El mensaje es idéntico en ambos casos (CA2, CA3)."
        ),
        status.HTTP_403_FORBIDDEN: problem_response_spec(
            "Credenciales correctas pero la cuenta está suspendida (SCRUM-81 CA1)."
        ),
        status.HTTP_422_UNPROCESSABLE_ENTITY: problem_response_spec(
            "Datos de entrada inválidos"
        ),
        status.HTTP_429_TOO_MANY_REQUESTS: problem_response_spec(
            "Demasiados intentos fallidos para ese email (10 cada 15 minutos). "
            "Cuenta el email escrito, exista o no."
        ),
    },
)
def login(
    body: LoginRequest,
    service: SessionServiceDep,
) -> SessionResponse:
    auth_result = service.login(body)
    return SessionResponse(data=auth_result)


@router.post(
    "/google",
    response_model=SessionResponse,
    status_code=status.HTTP_200_OK,
    operation_id="loginWithGoogle",
    summary="Iniciar sesión con Google",
    description=(
        "SCRUM-21 CA1, CA2 y CA3. Verifica el ID token de Google (firma, `iss`, "
        "`exp`, `aud` y `email_verified`). Busca la cuenta por el `sub`, luego "
        "por email verificado (la vincula) y si no existe la crea sin contraseña. "
        "Si la cuenta tiene 2FA responde `mfaRequired`, igual que `POST /sessions`."
    ),
    responses={
        status.HTTP_200_OK: {
            "description": "Login exitoso (o `mfaRequired` si la cuenta tiene 2FA).",
        },
        status.HTTP_401_UNAUTHORIZED: problem_response_spec(
            "ID token inválido, vencido, de otra audiencia o con el email sin verificar."
        ),
        status.HTTP_403_FORBIDDEN: problem_response_spec("La cuenta está suspendida."),
        status.HTTP_422_UNPROCESSABLE_ENTITY: problem_response_spec(
            "Falta el `idToken`."
        ),
        status.HTTP_503_SERVICE_UNAVAILABLE: problem_response_spec(
            "No se pudo contactar a Google (CA3): el cliente ofrece el login con correo y contraseña."
        ),
    },
)
def login_with_google(
    body: GoogleLoginRequest,
    service: SessionServiceDep,
) -> SessionResponse:
    return SessionResponse(data=service.login_with_google(body))


@router.post(
    "/mfa",
    response_model=MfaLoginResponse,
    response_model_exclude_unset=True,
    status_code=status.HTTP_200_OK,
    operation_id="verifyMfaLogin",
    summary="Completar el login con el segundo factor",
    description=(
        "SCRUM-23 CA2, CA3 y CA4. Recibe el `mfaToken` de `POST /sessions` y "
        "un código TOTP o un código de recuperación (exactamente uno). El token "
        "vence a los 5 minutos y admite 5 intentos. Con un código de "
        "recuperación suma `recoveryCodesRemaining`."
    ),
    responses={
        status.HTTP_401_UNAUTHORIZED: problem_response_spec(
            "Código incorrecto, o `mfaToken` vencido, usado o agotado. El `detail` "
            "distingue 'El código no es válido.' de 'La verificación venció...'."
        ),
        status.HTTP_403_FORBIDDEN: problem_response_spec(
            "La cuenta fue suspendida después del primer paso."
        ),
        status.HTTP_422_UNPROCESSABLE_ENTITY: problem_response_spec(
            "Falta el `mfaToken`, o no viene exactamente uno de `code` y "
            "`recoveryCode`, o alguno tiene mal el formato."
        ),
    },
)
def verify_mfa_login(
    body: MfaLoginRequest,
    service: SessionServiceDep,
) -> MfaLoginResponse:
    return MfaLoginResponse(data=service.verify_mfa(body))


@router.delete(
    "",
    status_code=status.HTTP_204_NO_CONTENT,
    operation_id="logout",
    summary="Cerrar sesión",
    description=(
        "CA5 de 'Login con email y contraseña': invalida la sesión actual. "
        "El token usado en esta llamada no debe poder reutilizarse después."
    ),
    responses={
        status.HTTP_204_NO_CONTENT: {
            "description": "Sesión invalidada exitosamente.",
        },
        status.HTTP_401_UNAUTHORIZED: problem_response_spec(
            "No hay sesión activa o el token ya es inválido."
        ),
    },
)
def logout(
    service: SessionServiceDep,
    credentials: Annotated[
        HTTPAuthorizationCredentials | None, Depends(bearer_scheme)
    ] = None,
) -> Response:
    if credentials is None or not credentials.credentials:
        raise ProblemException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            title="Sesión inválida",
            detail="No hay sesión activa o el token ya es inválido",
        )

    service.logout(credentials.credentials)
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.post(
    "/refresh",
    response_model=SessionResponse,
    status_code=status.HTTP_200_OK,
    operation_id="refreshSession",
    summary="Renovar el access token sin re-autenticación",
    description=(
        "CA4 de 'Login con email y contraseña': permite conservar la acción "
        "pendiente cuando el access token expiró pero la sesión (refresh "
        "token) sigue siendo válida."
    ),
    responses={
        status.HTTP_200_OK: {
            "description": "Nuevo access token emitido.",
        },
        status.HTTP_401_UNAUTHORIZED: problem_response_spec(
            "Refresh token inválido, expirado o revocado (sesión expirada, redirige a login)."
        ),
        status.HTTP_422_UNPROCESSABLE_ENTITY: problem_response_spec(
            "Datos de entrada inválidos"
        ),
    },
)
def refresh_session(
    body: RefreshSessionRequest,
    service: SessionServiceDep,
) -> SessionResponse:
    auth_result = service.refresh_session(body)
    return SessionResponse(data=auth_result)
