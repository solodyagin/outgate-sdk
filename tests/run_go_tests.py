"""Keep Go test output and publish bounded failure context as CI annotations."""
import collections
import json
import subprocess
import sys


def escaped(value):
    return value.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")


def main():
    # Windows redirected stdout can default to a legacy code page. Go test
    # emits UTF-8, including Unicode subtest names and request diagnostics.
    sys.stdout.reconfigure(encoding="utf-8", errors="backslashreplace")
    tails = collections.defaultdict(lambda: collections.deque(maxlen=20))
    with subprocess.Popen(
        ["go", "test", "-json", *sys.argv[1:]], stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT, text=True, encoding="utf-8", errors="replace",
    ) as process:
        for line in process.stdout:
            try:
                event = json.loads(line)
            except json.JSONDecodeError:
                print(line, end="", flush=True)
                tails[""].append(line[-4096:])
                continue
            package = event.get("Package", "")
            tail = tails[package]
            output = event.get("Output", "")
            if output:
                print(output, end="", flush=True)
                tail.append(output[-4096:])
            if event.get("Action") == "fail":
                name = event.get("Test", event.get("Package", "go test"))
                detail = (name + "\n" + "".join(tail))[-12000:]
                print("::error title=Go test failed::" + escaped(detail), flush=True)
            if event.get("Action") in {"pass", "skip", "fail"} and "Test" not in event:
                tails.pop(package, None)
        return process.wait()


if __name__ == "__main__":
    sys.exit(main())
