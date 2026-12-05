"""Unit test of the USB log reader with a SYNTHETIC log (made-up device)."""
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from forensix import usblog  # noqa: E402

DEV = r"SWD\WPDBUSENUM\_??_USBSTOR#DISK&VEN_TESTCO&PROD_TEST_DRIVE&REV_1.00#TEST123456&0#{x}"
CSV = ("Level,Date and Time,Source,Event ID,Task Category\n"
       f'Information,1/1/2026 10:00:00 AM,DF,2003,Load,"The UMDF Host Process has been asked to load drivers for device {DEV}."\n'
       f'Information,1/1/2026 10:00:01 AM,DF,2100,Pnp,"Received a Pnp or Power operation (27, 20) for device {DEV}."\n'
       f'Information,1/1/2026 10:05:00 AM,DF,2102,Pnp,"Forwarded a finished Pnp or Power operation (27, 23) to the lower driver for device {DEV} with status 0x0."\n')
XML = ("<Events><Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><EventID>2003</EventID>"
       "<TimeCreated SystemTime='2026-01-01T02:00:00.000Z'/></System><UserData><A><InstanceId>"
       + DEV.replace("&", "&amp;") + "</InstanceId></A></UserData></Event></Events>")


class UsbLog(unittest.TestCase):
    def read(self, text, suffix):
        with tempfile.NamedTemporaryFile("w", suffix=suffix, delete=False, encoding="utf-8") as f:
            f.write(text)
        return usblog.parse(f.name)

    def test_csv(self):
        events = self.read(CSV, ".csv")
        self.assertEqual([e["id"] for e in events], [2003, 2100, 2102])
        self.assertEqual(events[0]["serial"], "TEST123456")
        self.assertEqual([e["id"] for e in usblog.key_events(events)], [2003, 2102])
        self.assertEqual(events[2]["meaning"], "surprise removal")

    def test_time_order(self):
        rows = [f'Information,1/1/2026 {t},DF,2003,Load,"Load drivers for device {DEV}."\n'
                for t in ("1:00:00 PM", "10:00:00 AM", "9:00:00 AM")]
        events = self.read("Level,Date and Time,Source,Event ID,Task Category\n" + "".join(rows), ".csv")
        self.assertEqual([e["time"][9:] for e in events], ["9:00:00 AM", "10:00:00 AM", "1:00:00 PM"])

    def test_xml(self):
        events = self.read(XML, ".xml")
        self.assertEqual((events[0]["vendor"], events[0]["product"]), ("TESTCO", "TEST_DRIVE"))


if __name__ == "__main__":
    unittest.main()
