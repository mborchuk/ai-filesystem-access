"""Makes docs/demo/demo.gif: an assistant asks for a file, the user approves.

    uv run --with pillow python docs/demo/make.py [path to ai-filesystem-access]

The terminal and the tool results are recorded from the real program, which runs
on made-up files in a temporary directory. Only that directory's path is
replaced, with /Users/alex. The chat around the tool calls is written here.
Needs macOS or Linux.
"""

import json
import os
import pathlib
import pty
import re
import select
import subprocess
import sys
import tempfile
import textwrap
import time

from PIL import Image, ImageDraw, ImageFont

HOME = "/Users/alex"
FILE = "Documents/Invoices/december.txt"


def record(binary):
    """Returns the terminal output before and after the answer, and both tool results."""
    with tempfile.TemporaryDirectory() as tmp:
        root = pathlib.Path(tmp).resolve()
        (root / FILE).parent.mkdir(parents=True)
        (root / FILE).write_text("Client: Northwind\nTotal: 1,250.00 EUR\nDue: 15 January\n")
        (root / "cfg").mkdir(mode=0o700)
        config = root / "cfg/config.yaml"
        config.write_text("version: 1\nclients:\n  assistant:\n    enabled: true\n    ask_for_access: true\n")
        config.chmod(0o600)
        env = dict(os.environ, HOME=str(root), AI_FILESYSTEM_ACCESS_CONFIG=str(config),
                   AI_FILESYSTEM_ACCESS_STATE_DIR=str(root / "cfg/state"))
        main, sub = pty.openpty()
        watch = subprocess.Popen([binary, "approvals", "watch"], stdin=sub, stdout=sub, stderr=sub, env=env)
        serve = subprocess.Popen([binary, "serve", "--client", "assistant"], stdin=subprocess.PIPE,
                                 stdout=subprocess.PIPE, env=env, text=True)

        def screen(until):
            """Reads the terminal until the text has appeared and output has stopped."""
            text, end = "", time.time() + 15
            while time.time() < end:
                if select.select([main], [], [], 0.5)[0]:
                    text += os.read(main, 65536).decode().replace("\r", "")
                elif until in text:
                    return text.replace(str(root), HOME)
            raise SystemExit(f"no {until!r} in {text!r}")

        def send(method, params, wait=True):
            message = {"jsonrpc": "2.0", "method": method, "params": params}
            serve.stdin.write(json.dumps(message | ({"id": 1} if wait else {})) + "\n")
            serve.stdin.flush()
            return json.loads(serve.stdout.readline())["result"] if wait else None

        def read():
            result = send("tools/call", {"name": "read_file", "arguments": {"path": str(root / FILE)}})
            return json.loads(result["content"][0]["text"])

        try:
            send("initialize", {"protocolVersion": "2025-06-18", "capabilities": {},
                                "clientInfo": {"name": "demo", "version": "1"}})
            send("notifications/initialized", {}, wait=False)
            waiting = screen("to stop.\n")
            refused = read()
            request = screen("Your answer: ")
            os.write(main, b"once\n")
            answered = screen("once\n")
            return waiting, request, answered, refused, read()
        finally:
            watch.kill()
            serve.kill()


SCALE, WIDTH, CHAT, TERM = 2, 840, 236, 500
BG, PANEL, LINE = "#0d1117", "#161b22", "#30363d"
TEXT, DIM, BLUE, AMBER, GREEN = "#e6edf3", "#8b949e", "#79c0ff", "#e3b341", "#56d364"


def font(size, *names):
    for name, index in names:
        try:
            return ImageFont.truetype(name, size * SCALE, index=index)
        except OSError:
            pass
    raise SystemExit("no font found")


MONO = font(14, ("/System/Library/Fonts/Menlo.ttc", 0), ("DejaVuSansMono.ttf", 0))
SANS = font(16, ("/System/Library/Fonts/Helvetica.ttc", 0), ("DejaVuSans.ttf", 0))
SMALL = font(12, ("/System/Library/Fonts/Helvetica.ttc", 0), ("DejaVuSans.ttf", 0))


def frame(chat, term, cursor=False):
    image = Image.new("RGB", (WIDTH * SCALE, (CHAT + TERM) * SCALE), BG)
    draw = ImageDraw.Draw(image)

    def text(x, y, value, fill, face):
        draw.text((x * SCALE, y * SCALE), value, fill, face)
        return x + draw.textlength(value, face) / SCALE

    for top, height, title in ((10, CHAT - 15, "AI assistant"), (CHAT + 5, TERM - 15, "Your terminal")):
        box = [v * SCALE for v in (10, top, WIDTH - 10, top + height)]
        draw.rounded_rectangle(box, 8 * SCALE, PANEL, LINE, SCALE)
        text(26, top + 10, title, DIM, SMALL)
    y = 46
    for who, parts in chat:
        x = text(26, y + (2 if who == "tool" else 0), {"you": "You", "ai": "AI", "tool": ""}[who], DIM, SANS)
        x = 70
        for value, color in parts:
            x = text(x, y, value, color, MONO if who == "tool" else SANS)
        y += 34
    y = CHAT + 40
    lines = [part for line in term.split("\n") for part in textwrap.wrap(line, 92, drop_whitespace=False) or [""]]
    for number, value in enumerate(lines):
        color = TEXT
        if value.startswith("$ "):
            color = GREEN
        elif value.startswith("Request "):
            color = AMBER
        elif value.startswith("Approved "):
            color = GREEN
        x = text(26, y, value, color, MONO)
        if cursor and number == len(lines) - 1:
            draw.rectangle([v * SCALE for v in (x + 1, y, x + 9, y + 17)], fill=TEXT)
        y += 19
    return image


def main():
    out = pathlib.Path(__file__).with_name("demo.gif")
    waiting, request, answered, refused, allowed = record(sys.argv[1] if len(sys.argv) > 1 else "ai-filesystem-access")
    code = refused["error"]["code"]
    total = re.search(r"Total: (.*)", allowed["content"]).group(1)
    due = re.search(r"Due: (.*)", allowed["content"]).group(1)

    frames, times = [], []

    def show(ms, *args, **kwargs):
        frames.append(frame(*args, **kwargs))
        times.append(ms)

    term = "$ ai-filesystem-access approvals watch\n" + waiting
    question = "What is the total on the December invoice?"
    call = [(f"read_file ~/{FILE}  ", BLUE)]
    show(900, [], term)
    for end in range(3, len(question) + 3, 3):
        show(70, [("you", [(question[:end], TEXT)])], term)
    chat = [("you", [(question, TEXT)])]
    show(600, chat, term)
    show(800, chat + [("tool", call)], term)
    chat += [("tool", call + [(code, AMBER)])]
    show(900, chat, term)
    chat += [("ai", [("I need your approval to read this file.", TEXT)])]
    show(900, chat, term)
    term += request
    show(3800, chat, term, cursor=True)
    for end in range(1, 5):
        show(160, chat, term + "once"[:end], cursor=True)
    show(500, chat, term + "once", cursor=True)
    term += answered.rstrip("\n")
    show(1300, chat, term)
    chat += [("tool", call + [("allowed once", GREEN)])]
    show(900, chat, term)
    chat += [("ai", [(f"The total is {total}, due {due}.", TEXT)])]
    show(4500, chat, term)

    palette = frames[-1].quantize(64)
    images = [f.quantize(palette=palette, dither=Image.Dither.NONE) for f in frames]
    images[0].save(out, save_all=True, append_images=images[1:], duration=times, loop=0, optimize=True)
    print(f"{out}: {len(frames)} frames, {sum(times) / 1000:.1f} s, {out.stat().st_size // 1024} KB")
    print(term)
    print(json.dumps(allowed)[:300])


main()
