lines=[f"Dec 01 10:00:0{i} lab sshd[1]: Failed password for root from 203.0.113.7 port 50{i} ssh2" for i in range(6)]
lines.append("Dec 01 10:01:00 lab sshd[1]: Accepted password for root from 203.0.113.7 port 5010 ssh2")
open("samples/auth.log","w").write("\n".join(lines)+"\n")
