FROM python:3.12-slim

# Unbuffered logs for real-time output in Docker
ENV PYTHONUNBUFFERED=1

WORKDIR /app

# Copy and install dependencies
COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt

# Copy application source code
COPY . .

# Exposed port
EXPOSE 8080

# Start server via python main module
CMD ["sh", "-c", "alembic upgrade head && python -m app.main"]
