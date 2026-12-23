import argparse
from pathlib import Path
from .loganalyst import analyse
from .router import Router
def main():
 ap=argparse.ArgumentParser(); ap.add_argument("file"); ap.add_argument("--public",action="store_true"); args=ap.parse_args()
 path=Path(args.file)
 if path.stat().st_size>1_000_000: raise SystemExit("File too large (1 MB limit).")
 findings=analyse(path.read_text(errors="replace"))
 result=Router().ask("Explain these findings for a junior SOC analyst and list 3 checks to do next.",data="\n".join(findings),sensitivity="public" if args.public else "private")
 print("Findings:"); print("\n".join(findings)); print(f"\nAI explanation (via {result['provider']}):"); print(result["answer"])
if __name__=="__main__": main()
