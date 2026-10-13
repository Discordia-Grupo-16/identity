import cloudinary
from fastapi.security import api_key

from app.core.config import get_settings

def init_cloudinary():
    settings = get_settings()
    cloudinary.config(
        cloud_name = settings.CLOUDINARY_CLOUD_NAME,
        api_key = settings.CLOUDINARY_API_KEY,
        api_secret = settings.CLOUDINARY_API_SECRET,
        secure=True
    )
