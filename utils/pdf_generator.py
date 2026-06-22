from reportlab.pdfgen import canvas

def create_report(
    filepath,
    url,
    result,
    confidence,
    risk
):

    pdf = canvas.Canvas(filepath)

    pdf.drawString(50, 800, "URL Security Report")

    pdf.drawString(50, 760, f"URL: {url}")

    pdf.drawString(50, 730, f"Prediction: {result}")

    pdf.drawString(50, 700, f"Confidence: {confidence}%")

    pdf.drawString(50, 670, f"Risk Score: {risk}")

    pdf.save()