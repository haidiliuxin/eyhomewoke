from sigma_sysmon import analyze
from ui.monitor_page import MonitorPage, safe_cell


def test_monitor_timeline(qtbot):
    def event(i, guid, parent, image):
        return rf"""<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
        <System><Provider Name="Microsoft-Windows-Sysmon"/><EventID>1</EventID>
        <EventRecordID>{i}</EventRecordID></System>
        <EventData><Data Name="Image">C:\demo\{image}</Data>
        <Data Name="ProcessId">42</Data><Data Name="ProcessGuid">{guid}</Data>
        <Data Name="ParentProcessGuid">{parent}</Data>
        <Data Name="CommandLine">sensitive fixture</Data></EventData></Event>"""
    pack = [dict(category="process_creation", id="test-1", name="Sample alert",
                 sql="SELECT * FROM logs WHERE Image LIKE '%child.exe'")]
    batch = analyze(pack, [event(1,"a","","one.exe"), event(2,"b","a","child.exe"),
                           event(3,"c","","unrelated.exe")])
    assert "sensitive fixture" not in str(batch)
    page = MonitorPage()
    qtbot.addWidget(page)
    page.queue.put(batch)
    page.drain()
    assert page.total == 3 and page.alerts == 1
    page.follow(2,0)
    assert [r["guid"] for r in page.visible] == ["b","a"]
    page.only.setChecked(True)
    assert len(page.visible) == 1
    page.table.selectRow(0)
    assert "test-1" in page.detail.text()
    assert safe_cell("=formula").startswith("'")


def test_stop_and_close(qtbot, monkeypatch):
    import time
    import sigma_compile
    from ui import monitor_page
    closed = []
    class Source:
        def read(self):
            time.sleep(.01)
            return []
        def close(self):
            closed.append(True)

    monkeypatch.setattr(monitor_page, "Subscription", Source)
    monkeypatch.setattr(sigma_compile,"compile_rules",lambda _: [dict(category="file_event")])
    page = MonitorPage()
    qtbot.addWidget(page)
    page.begin()
    try:
        qtbot.waitUntil(lambda: "监控中" in page.status.text())
    finally:
        page.halt()
        qtbot.waitUntil(lambda: page.worker is None)
    assert closed and page.start.isEnabled()
