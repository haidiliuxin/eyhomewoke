"""Training-only synthetic PDF controls and separate cross-renderer regression cases."""
from io import BytesIO
from itertools import product


def training_controls():
    from reportlab.pdfgen.canvas import Canvas

    for pages, links, compress in product((1, 3, 6, 9, 12), (1, 2, 3, 5, 8), (0, 1)):
        buf = BytesIO()
        doc = Canvas(buf, invariant=1, pageCompression=compress)
        for page in range(pages):
            doc.drawString(40, 780, f"Bibliography - section {page+1}")
            for j in range(links):
                y = 720 - j*30
                doc.drawString(40, y, f"Further reading {page}.{j}")
                doc.linkURL(f"https://example.net/book/{page}/{j}", (40, y, 150, y+12))
            doc.showPage()
        doc.save()
        yield buf.getvalue()


def independent_controls():
    import pymupdf as pdf

    for pages, links, compress in product((1, 2, 4, 7, 11), (0, 1, 3, 6), (0, 1)):
        with pdf.open() as doc:
            for i in range(pages):
                page = doc.new_page()
                page.insert_text((60, 50), f"Index of public resources: {i+1}")
                for j in range(links):
                    y = 90 + 40*j
                    page.insert_text((60,y), f"Chapter {i+1} - resource {j+1}")
                    page.insert_link(dict(kind=pdf.LINK_URI, uri=f"https://example.com/{i}/{j}",
                                          **{"from":pdf.Rect(60,y-12,210,y+2)}))
            yield doc.tobytes(deflate=compress, no_new_id=True)


if __name__ == "__main__":
    import sys
    from engine.pe_model import Model
    samples = list(independent_controls())
    for path in sys.argv[1:]:
        m = Model(path)
        print(path, sum(m.score(b) >= m.pdf_threshold for b in samples), "/", len(samples))
