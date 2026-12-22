# A small Linux image with Python
FROM python:3.14-slim

WORKDIR /app

# Install the exact versions from requirements.txt
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY . .

# Do not run as root: a break-in then gets fewer rights
RUN useradd --create-home labloan && chown labloan /app
USER labloan

EXPOSE 5000

# Fresh demo data at every start, then the app.
# The secrets come from --env-file .env when the container starts, never from the image.
CMD ["sh", "-c", "python init_db.py && exec flask --app app run --host 0.0.0.0 --port 5000"]
