# ScamShield — production image (Render / Railway / any Docker host)
FROM python:3.12-slim

# Tesseract OCR for screenshot scanning
RUN apt-get update && apt-get install -y --no-install-recommends tesseract-ocr \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt gunicorn

COPY . .
# Retrain inside the image so the model always matches the installed scikit-learn version
RUN python data/build_dataset.py && python model/train.py && python tests/evaluate_hybrid.py > /dev/null

ENV PORT=10000
EXPOSE 10000
CMD gunicorn app:app --bind 0.0.0.0:$PORT --workers 2 --timeout 60
