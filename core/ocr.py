"""OCR: extracts text from a screenshot of an SMS / WhatsApp chat using Tesseract."""
from PIL import Image, ImageFilter, ImageOps, ImageStat
import pytesseract


def extract_text(file_stream) -> str:
    img = Image.open(file_stream)
    img = ImageOps.exif_transpose(img).convert("L")          # grayscale
    if img.width < 1000:                                       # upscale small screenshots
        r = 1000 / img.width
        img = img.resize((1000, int(img.height * r)), Image.LANCZOS)
    # dark-mode screenshots: invert so text is dark on light
    if ImageStat.Stat(img).mean[0] < 110:
        img = ImageOps.invert(img)
    img = img.filter(ImageFilter.SHARPEN)
    text = pytesseract.image_to_string(img, config="--oem 3 --psm 6")
    return " ".join(text.split())
