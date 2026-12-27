"""One exact harness-only change to suppress emulator-generated transient heads-up.
Never changes production APK or device outside isolated test emulator.
"""
import sys
from pathlib import Path
root=Path(sys.argv[1])/'miniroute-ci'
wrapper=root/'design-isolated-emulator.sh';smoke=root/'design-emulator-smoke.sh'
def once(data,a,b):
    if data.count(a)!=1:raise RuntimeError('Reviewed fixture anchor mismatch')
    return data.replace(a,b)
w=wrapper.read_text()
anchor='"$ADB" shell cmd connectivity airplane-mode enable >/dev/null'
w=once(w,anchor,'''# Disposable test system only. Disable heads-up before the first radio toggle.
"$ADB" shell settings put global heads_up_notifications_enabled 0 >/dev/null
[[ "$("$ADB" shell settings get global heads_up_notifications_enabled | tr -d '\\r')" == 0 ]]
'''+anchor)
w=once(w,'"$ADB" shell svc data disable >/dev/null','''"$ADB" shell svc data disable >/dev/null
"$ADB" shell cmd statusbar collapse >/dev/null
sleep 8''')
w=once(w,"offline-confirmed|display-configured","offline-confirmed|overlay-cleared|display-configured")
wrapper.write_text(w)
s=smoke.read_text()
s=once(s,'phase offline-confirmed','''phase offline-confirmed
[[ "$("$ADB" shell settings get global heads_up_notifications_enabled | tr -d '\\r')" == 0 ]]
"$ADB" shell cmd statusbar collapse >/dev/null
sleep 8
phase overlay-cleared''')
s=once(s,'  phase "$mode-launched"\n  assert_offline','''  phase "$mode-launched"
  assert_offline
  "$ADB" shell cmd statusbar collapse >/dev/null
  sleep 8
  focus="$("$ADB" shell dumpsys window)"
  grep -Eq 'mCurrentFocus=.*org\\.miniroute\\.quiche' <<< "$focus"
  assert_offline''')
# Every capture verifies app focus again; existing accessibility and PNG checks retained.
s=once(s,'    "$ADB" shell rm -f "$remote" >/dev/null\n    rm -f "$out/android-$mode.png"','''    [[ "$("$ADB" shell settings get global heads_up_notifications_enabled | tr -d '\\r')" == 0 ]]
    focus="$("$ADB" shell dumpsys window)"
  grep -Eq 'mCurrentFocus=.*org\\.miniroute\\.quiche' <<< "$focus"
    "$ADB" shell rm -f "$remote" >/dev/null
    rm -f "$out/android-$mode.png"''')
smoke.write_text(s)
