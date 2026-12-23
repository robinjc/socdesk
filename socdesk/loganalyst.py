import re
from collections import Counter
FAILED=re.compile(r"Failed password for (?:invalid user )?(\S+) from (\S+)")
ACCEPTED=re.compile(r"Accepted \S+ for (\S+) from (\S+)")
def analyse(text):
 fails,findings=Counter(),[]
 for line in text.splitlines():
  m=FAILED.search(line)
  if m:
   fails[m.group(2)]+=1; continue
  m=ACCEPTED.search(line)
  if m and fails[m.group(2)]>=5:
   findings.append(f"HIGH: login for '{m.group(1)}' succeeded from {m.group(2)} after {fails[m.group(2)]} failures (ATT&CK T1110 Brute Force)")
 for ip,n in fails.items():
  if n>=5: findings.append(f"MEDIUM: {n} failed logins from {ip} (ATT&CK T1110)")
 return findings or ["No brute-force pattern found by the rules."]
