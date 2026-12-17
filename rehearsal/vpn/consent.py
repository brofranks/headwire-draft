import re
import subprocess
import xml.etree.ElementTree as ET

def shell(*args):
    return subprocess.check_output(["adb", "shell", *args], text=True)

shell("uiautomator", "dump", "/sdcard/hwrc-ui.xml")
ui = ET.fromstring(shell("cat", "/sdcard/hwrc-ui.xml"))
controls = [n.attrib for n in ui.iter("node") if n.get("package") == "com.android.vpndialogs"]
print("VPN dialog controls",[(n["resource-id"],n["text"]) for n in controls if n["clickable"]=="true"])
button = next(n for n in controls if n["resource-id"] == "android:id/button1" and n["enabled"]=="true")
x,y,r,b = map(int,re.findall(r"\d+",button["bounds"]))
shell("input","tap",str((x+r)//2),str((y+b)//2))
