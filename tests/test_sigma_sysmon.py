from io import BytesIO
from sigma_sysmon import replay


def test_channel_and_event_filter():
    pack = [dict(category="process_creation", id="demo",
                 sql="SELECT * FROM logs WHERE Image LIKE '%demo.exe'")]
    def event(eid, provider):
        return (f'<Event><System><Provider Name="{provider}"/><EventID>{eid}</EventID>'
                '</System><EventData><Data Name="Image">demo.exe</Data></EventData></Event>')
    xml = ('<Events>'+event(1,"Microsoft-Windows-Sysmon")+event(11,"Microsoft-Windows-Sysmon")
           +event(1,"other")+'</Events>')
    result = replay(pack, BytesIO(xml.encode()))
    assert result["events"] == 2
    assert result["hits"] == {"demo":1}
