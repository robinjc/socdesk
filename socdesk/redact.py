import re
PATTERNS=[
 ("PRIVATE_KEY",r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(-----END [A-Z ]*PRIVATE KEY-----|$)"),
 ("BEARER",r"(?i)bearer\s+[A-Za-z0-9._\-]+"),
 ("SECRET",r"(?i)(password|passwd|pwd|token|api[_-]?key|secret)\s*[:=]\s*\S+"),
 ("EMAIL",r"[\w.+-]+@[\w-]+\.[\w.]+"),
 ("IP",r"\b(?:\d{1,3}\.){3}\d{1,3}\b"),
]
def redact(text):
 counts={}
 for label,pattern in PATTERNS:
  text,n=re.subn(pattern,f"[{label}_REDACTED]",text,flags=re.S)
  if n: counts[label]=n
 return text,counts
