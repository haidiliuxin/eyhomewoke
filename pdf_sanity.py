import io,json,sys
from reportlab.pdfgen.canvas import Canvas
from engine.pe_model import Model

model=Model(sys.argv[1] if len(sys.argv)>1 else 'models/hybrid-pdf-pilot.json')
rows=[]
for pages in [1,2,5,10]:
    for links in [0,1,4]:
        for compression in [0,1]:
            buf=io.BytesIO()
            c=Canvas(buf,invariant=1,pageCompression=compression)
            for page in range(pages):
                c.drawString(40,770,"Course notes: sample %d" % page)
                for j in range(links):
                    y=700-20*j
                    c.drawString(40,y,"Reference %d" % j)
                    c.linkURL("https://example.org/reference/%d"%j,(40,y,150,y+12))
                c.showPage()
            c.save()
            score=model.score(buf.getvalue())
            rows.append(dict(pages=pages,links=links,compression=compression,score=score,hit=score>=model.pdf_threshold))
print(sum(r['hit'] for r in rows),len(rows),max(r['score'] for r in rows))
with open('pdf-check.json','w') as f:
    json.dump(rows,f,indent=2)
