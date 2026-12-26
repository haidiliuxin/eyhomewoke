from experiment import correlate
from ui.dashboard import Dashboard,summary


def test_snapshot(qtbot):
    page = Dashboard(lambda _: None)
    qtbot.addWidget(page)
    assert summary(page.rows)==[(59,68),(15,68),(58,64),(0,68),(0,0)]
    page.select.setCurrentIndex(1)
    assert page.table.rowCount()==9
    page.unique.setChecked(True)
    assert page.cards[0][0].value_label.text()=="85.94%"


def test_guid_not_pid(tmp_path):
    def xml(num,guid,hashes,cmd):
        return f"""<Event><System><Provider Name="Microsoft-Windows-Sysmon"/>
        <EventID>{num}</EventID></System><EventData><Data Name="ProcessGuid">{guid}</Data>
        <Data Name="ProcessId">12</Data><Data Name="Hashes">{hashes}</Data>
        <Data Name="Image">{cmd}</Data></EventData></Event>"""
    path = tmp_path/"events.xml"
    path.write_text("<Events>"+xml(1,"a","SHA256="+"A"*64,"good")
                    +xml(1,"b","SHA256="+"b"*64,"good")
                    +xml(11,"a","","fixture")+"</Events>")
    rows=[dict(status="ok",sha256=c*64) for c in "abc"]
    correlate(rows,path,[dict(category="file_event",id="1",name="demo",
                              sql="SELECT * FROM logs WHERE Image='fixture'")])
    assert [r["dynamic"] for r in rows]==["hit","unscored","no_log"]
    assert [r["related_events"] for r in rows]==[2,1,0]
