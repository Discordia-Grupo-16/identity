import logging
from http import HTTPStatus

from fastapi import FastAPI, HTTPException, Request, status
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException as StarletteHTTPException

from app.schemas.errors import ErrorResponse

logger = logging.getLogger("identity")


class ProblemException(HTTPException):
    def __init__(
        self,
        status_code: int,
        title: str,
        detail: str,
        headers: dict[str, str] | None = None,
    ):
        super().__init__(status_code=status_code, detail=detail, headers=headers)
        self.title = title
        self.detail_message = detail


def problem_json_response(
    status_code: int,
    title: str,
    detail: str,
    instance: str,
    headers: dict[str, str] | None = None,
) -> JSONResponse:
    content = ErrorResponse(
        type="about:blank",
        title=title,
        status=status_code,
        detail=detail,
        instance=instance,
    ).model_dump()
    return JSONResponse(
        status_code=status_code,
        content=content,
        media_type="application/problem+json",
        headers=headers,
    )


def setup_exception_handlers(app: FastAPI) -> None:
    @app.exception_handler(ProblemException)
    async def problem_exception_handler(
        request: Request, exc: ProblemException
    ) -> JSONResponse:
        return problem_json_response(
            status_code=exc.status_code,
            title=exc.title,
            detail=exc.detail_message,
            instance=request.url.path,
            headers=exc.headers,
        )

    @app.exception_handler(RequestValidationError)
    async def validation_exception_handler(
        request: Request, exc: RequestValidationError
    ) -> JSONResponse:
        # Format the first validation error into the detail string
        errors = exc.errors()
        if errors:
            first_err = errors[0]
            loc = " -> ".join(str(item) for item in first_err.get("loc", []))
            msg = first_err.get("msg", "Invalid request")
            detail = f"{loc}: {msg}" if loc else msg
        else:
            detail = "Invalid request payload."

        return problem_json_response(
            status_code=status.HTTP_400_BAD_REQUEST,
            title="Bad Request",
            detail=detail,
            instance=request.url.path,
        )

    @app.exception_handler(StarletteHTTPException)
    async def http_exception_handler(
        request: Request, exc: StarletteHTTPException
    ) -> JSONResponse:
        try:
            title = HTTPStatus(exc.status_code).phrase
        except ValueError:
            title = "HTTP Error"

        return problem_json_response(
            status_code=exc.status_code,
            title=title,
            detail=str(exc.detail),
            instance=request.url.path,
            headers=exc.headers,
        )

    @app.exception_handler(Exception)
    async def unhandled_exception_handler(
        request: Request, exc: Exception
    ) -> JSONResponse:
        logger.exception("Unhandled server error processing request: %s", exc)
        return problem_json_response(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            title="Internal Server Error",
            detail="An unexpected error occurred. Please try again later.",
            instance=request.url.path,
        )
