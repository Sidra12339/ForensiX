"""USB history from an exported DriverFrameworks-UserMode event log (XML or CSV)."""
import csv
import datetime
import re
import xml.etree.ElementTree as ET

DEVICE = re.compile(r"USBSTOR[#\\]+DISK&(?:AMP;)?VEN_([^&#\\]*)&PROD_([^&#\\]*)&REV_([^#\\]*)[#\\]+([^#\\&]+)", re.I)
OPERATION = re.compile(r"\((\d+), (\d+)\)")
IDS = {2003, 2004, 2006, 2010, 2100, 2101, 2102, 2105, 2106}


def _meaning(event_id, op):
    if event_id == 2003:
        return "drivers loading: device connected"
    if op == ("27", "23"):
        return "surprise removal"
    if op == ("27", "2"):
        return "device removal"
    if op == ("27", "20"):
        return "state query (not a removal)"
    return "other driver activity"


def _event(event_id, when, text):
    m = DEVICE.search(text)
    if event_id not in IDS or not m:
        return None
    op = OPERATION.search(text)
    op = op.groups() if op else None
    return {"time": when, "id": event_id, "vendor": m.group(1), "product": m.group(2),
            "serial": m.group(4), "operation": f"({op[0]}, {op[1]})" if op else "",
            "meaning": _meaning(event_id, op)}


def _local(utc_text):
    try:
        t = datetime.datetime.strptime(utc_text[:19], "%Y-%m-%dT%H:%M:%S")
    except ValueError:
        return utc_text
    return t.strftime("%Y-%m-%d %H:%M:%S") + " UTC"


def _from_xml(path):
    for _, node in ET.iterparse(path):
        if node.tag.rsplit("}", 1)[-1] != "Event":
            continue
        event_id, when, words = 0, "", []
        for child in node.iter():
            tag = child.tag.rsplit("}", 1)[-1]
            if tag == "EventID" and child.text:
                event_id = int(child.text)
            elif tag == "TimeCreated":
                when = _local(child.get("SystemTime", ""))
            elif tag == "Message" and child.text:
                words.insert(0, child.text)
            elif ("Major" in tag or "Minor" in tag) and child.text:
                words.append(f"{'Major' if 'Major' in tag else 'Minor'}={int(child.text, 0)}")
            elif child.text:
                words.append(child.text)
        text = " ".join(words)
        if not OPERATION.search(text):
            pair = dict(re.findall(r"(Major|Minor)=(\d+)", text))
            if len(pair) == 2:
                text += f" ({pair['Major']}, {pair['Minor']})"
        found = _event(event_id, when, text)
        if found:
            yield found
        node.clear()


def _from_csv(path):
    with open(path, encoding="utf-8-sig", errors="replace", newline="") as f:
        for row in csv.reader(f):
            if len(row) >= 5 and row[3].isdigit():
                found = _event(int(row[3]), row[1], " ".join(row[4:]))
                if found:
                    yield found


def _when(event):
    """Sort key: compare real times, not text ("10:00" is later than "1:30")."""
    text = event["time"].replace(" UTC", "")
    for layout in ("%m/%d/%Y %I:%M:%S %p", "%Y-%m-%d %H:%M:%S", "%Y/%m/%d %H:%M:%S"):
        try:
            return 0, datetime.datetime.strptime(text, layout), ""
        except ValueError:
            pass
    return 1, datetime.datetime.min, text  # unknown layout: fall back to text order


def parse(path):
    reader = _from_csv if path.lower().endswith(".csv") else _from_xml
    events = list(reader(path))
    # Event Viewer exports newest first; reverse so same-second records keep their real order
    if events and _when(events[0]) > _when(events[-1]):
        events.reverse()
    return sorted(events, key=_when)


def key_events(events):
    """Connections and removals only."""
    return [e for e in events if e["id"] == 2003 or "removal" in e["meaning"] and "not" not in e["meaning"]]
