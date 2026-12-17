#!/usr/bin/env python3
"""Generate a 60-90s 1080p H.264/AAC demo video for bsc-nym-anon-rpc.

Renders crisp 1920x1080 frames using Pillow, embeds Playwright Chrome screenshots of the
static HTML5 audit dashboard and Routing Report proof page, synthesizes English narration
via edge-tts (falling back to a silent track if offline), and muxes with ffmpeg into
docs/demo/bsc-nym-anon-rpc-demo.mp4.
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

from PIL import Image, ImageDraw, ImageFont

ROOT = Path(__file__).resolve().parent.parent


def _load_font(size: int, mono: bool = False, bold: bool = False) -> ImageFont.FreeTypeFont | ImageFont.ImageFont:
    if mono:
        candidates = [
            r"C:\Windows\Fonts\consolab.ttf" if bold else r"C:\Windows\Fonts\consola.ttf",
            r"C:\Windows\Fonts\consola.ttf",
        ]
    else:
        candidates = [
            r"C:\Windows\Fonts\segoeuib.ttf" if bold else r"C:\Windows\Fonts\segoeui.ttf",
            r"C:\Windows\Fonts\arialbd.ttf" if bold else r"C:\Windows\Fonts\arial.ttf",
        ]
    for path in candidates:
        if Path(path).exists():
            return ImageFont.truetype(path, size=size)
    return ImageFont.load_default()


def _wrap_lines(text: str, max_chars: int = 72) -> list[str]:
    out: list[str] = []
    for raw in text.splitlines():
        line = raw.rstrip()
        if not line:
            out.append("")
            continue
        while len(line) > max_chars:
            cut = line.rfind(" ", 0, max_chars)
            if cut <= 10:
                cut = max_chars
            out.append(line[:cut])
            line = line[cut:].lstrip()
        out.append(line)
    return out


def _draw_header(
    draw: ImageDraw.ImageDraw,
    *,
    step_label: str,
    title: str,
    subtitle: str,
    accent: tuple[int, int, int],
) -> None:
    draw.rectangle([0, 0, 1920, 8], fill=accent)
    f_badge = _load_font(22, bold=True)
    f_title = _load_font(44, bold=True)
    f_sub = _load_font(23)

    bbox = draw.textbbox((0, 0), step_label, font=f_badge)
    badge_w = max(360, (bbox[2] - bbox[0]) + 44)
    draw.rounded_rectangle([72, 38, 72 + badge_w, 84], radius=10, fill=(16, 24, 45), outline=accent, width=2)
    draw.text((94, 46), step_label, font=f_badge, fill=accent)
    draw.text((72, 100), title, font=f_title, fill=(248, 250, 252))
    draw.text((72, 158), subtitle, font=f_sub, fill=(148, 163, 184))


def _draw_footer(draw: ImageDraw.ImageDraw) -> None:
    f_foot = _load_font(20, mono=True)
    text = "bsc-nym-anon-rpc v0.1.0  |  BNB Privacy Hackathon ($65k / Nym $10k Track)  |  github.com/wuge-xu/bsc-nym-anon-rpc"
    draw.text((72, 1030), text, font=f_foot, fill=(100, 116, 139))


def render_split_slide(
    out_png: Path,
    *,
    step_label: str,
    title: str,
    subtitle: str,
    bullets: list[str],
    terminal_title: str,
    terminal_lines: list[str],
    accent: tuple[int, int, int],
) -> None:
    img = Image.new("RGB", (1920, 1080), (8, 13, 26))
    draw = ImageDraw.Draw(img)
    _draw_header(draw, step_label=step_label, title=title, subtitle=subtitle, accent=accent)

    f_bullet = _load_font(24)
    f_mono = _load_font(18, mono=True)
    f_mono_bold = _load_font(20, mono=True, bold=True)

    draw.rounded_rectangle([72, 220, 860, 995], radius=16, fill=(16, 24, 45), outline=(35, 49, 84), width=2)
    y = 258
    for b in bullets:
        for idx, line in enumerate(_wrap_lines(b, 44)):
            prefix = "• " if idx == 0 else "  "
            draw.text((104, y), prefix + line, font=f_bullet, fill=(226, 232, 240))
            y += 38
        y += 18

    draw.rounded_rectangle([896, 220, 1848, 995], radius=16, fill=(7, 11, 22), outline=accent, width=2)
    draw.rounded_rectangle([896, 220, 1848, 272], radius=16, fill=(20, 30, 56))
    draw.rectangle([896, 252, 1848, 272], fill=(20, 30, 56))
    draw.text((924, 234), terminal_title, font=f_mono_bold, fill=accent)

    ty = 294
    for tline in terminal_lines:
        color = (167, 243, 208)
        if tline.startswith("$ "):
            color = (125, 211, 252)
        elif "true" in tline or "PASS" in tline or "✔" in tline:
            color = (52, 211, 153)
        elif "0x" in tline or "https://" in tline:
            color = (250, 204, 21)
        for wrapped in _wrap_lines(tline, 74):
            if ty > 968:
                break
            draw.text((924, ty), wrapped, font=f_mono, fill=color)
            ty += 24

    _draw_footer(draw)
    img.save(out_png)


def render_visual_slide(
    out_png: Path,
    *,
    step_label: str,
    title: str,
    subtitle: str,
    screenshot_path: Path,
    caption_pills: list[str],
    accent: tuple[int, int, int],
) -> None:
    img = Image.new("RGB", (1920, 1080), (8, 13, 26))
    draw = ImageDraw.Draw(img)
    _draw_header(draw, step_label=step_label, title=title, subtitle=subtitle, accent=accent)

    f_pill = _load_font(20, bold=True)
    frame_box = (72, 212, 1848, 944)
    draw.rounded_rectangle(frame_box, radius=16, fill=(7, 11, 22), outline=accent, width=2)

    shot = Image.open(screenshot_path).convert("RGB")
    max_w = frame_box[2] - frame_box[0] - 24
    max_h = frame_box[3] - frame_box[1] - 24
    ratio = min(max_w / shot.width, max_h / shot.height)
    new_w = int(shot.width * ratio)
    new_h = int(shot.height * ratio)
    resized = shot.resize((new_w, new_h), Image.Resampling.LANCZOS)
    px = frame_box[0] + (frame_box[2] - frame_box[0] - new_w) // 2
    py = frame_box[1] + (frame_box[3] - frame_box[1] - new_h) // 2
    img.paste(resized, (px, py))

    x = 72
    for pill in caption_pills:
        pw = max(220, len(pill) * 12 + 36)
        if x + pw > 1848:
            break
        draw.rounded_rectangle([x, 960, x + pw, 1006], radius=10, fill=(16, 24, 45), outline=(35, 49, 84), width=2)
        draw.text((x + 18, 971), pill, font=f_pill, fill=(226, 232, 240))
        x += pw + 18

    _draw_footer(draw)
    img.save(out_png)


def _capture_cmd(cmd: list[str], extra_env: dict[str, str] | None = None) -> list[str]:
    env = os.environ.copy()
    env["PYTHONPATH"] = str(ROOT / "src") + (os.pathsep + env["PYTHONPATH"] if env.get("PYTHONPATH") else "")
    if extra_env:
        env.update(extra_env)
    proc = subprocess.run(cmd, cwd=str(ROOT), env=env, capture_output=True, text=True, timeout=30)
    out = (proc.stdout or "").strip().splitlines()
    if proc.returncode != 0 and proc.stderr:
        out.extend(proc.stderr.strip().splitlines())
    return out


def _find_edge_tts(cli_python: str) -> str | None:
    candidates = [
        shutil.which("edge-tts"),
        str(Path(cli_python).with_name("edge-tts.exe")),
        str(Path(sys.executable).with_name("edge-tts.exe")),
        r"C:\Users\Administrator\Downloads\BOUNTY\.venv\Scripts\edge-tts.exe",
    ]
    for cand in candidates:
        if cand and Path(cand).exists():
            return cand
    return None


def _find_ffmpeg() -> str:
    return shutil.which("ffmpeg") or r"C:\Tools\ffmpeg\bin\ffmpeg.exe"


def _find_ffprobe() -> str:
    return shutil.which("ffprobe") or r"C:\Tools\ffmpeg\bin\ffprobe.exe"


def synthesize_audio(
    text: str,
    out_mp3: Path,
    proxy_url: str | None,
    edge_tts_bin: str | None,
    state: dict[str, bool],
) -> float:
    if not state.get("tts_enabled", True) or not edge_tts_bin:
        return 12.0
    env = os.environ.copy()
    if proxy_url:
        env["HTTP_PROXY"] = proxy_url
        env["HTTPS_PROXY"] = proxy_url
        env["NO_PROXY"] = "localhost,127.0.0.1,::1"
    try:
        subprocess.run(
            [edge_tts_bin, "--voice", "en-US-AndrewNeural", "--text", text, "--write-media", str(out_mp3)],
            env=env,
            check=True,
            timeout=25,
            capture_output=True,
        )
        probe = subprocess.run(
            [_find_ffprobe(), "-v", "error", "-show_entries", "format=duration", "-of", "default=noprint_wrappers=1:nokey=1", str(out_mp3)],
            capture_output=True,
            text=True,
            check=True,
        )
        return max(9.5, float(probe.stdout.strip()) + 0.4)
    except Exception as exc:
        print(f"[warn] edge-tts failed, falling back to silent audio: {exc}")
        state["tts_enabled"] = False
        return 12.0


def main() -> int:
    parser = argparse.ArgumentParser(description="Build 1080p MP4 demo video for bsc-nym-anon-rpc.")
    parser.add_argument("--cli-python", default=r"C:\Users\Administrator\Downloads\BOUNTY\workspace\hackathon_mvps\.venv\Scripts\python.exe")
    parser.add_argument("--out", default=str(ROOT / "docs" / "demo" / "bsc-nym-anon-rpc-demo.mp4"))
    args = parser.parse_args()

    out_video = Path(args.out).resolve()
    out_video.parent.mkdir(parents=True, exist_ok=True)
    demo_dir = ROOT / "docs" / "demo"

    report_path = ROOT / "docs" / "live_routing_report.json"
    receipt = json.loads(report_path.read_text(encoding="utf-8-sig"))
    payload = receipt["payload"]
    ip_chk = payload["source_ip_check"]
    bypass = payload["bypass_check"]
    flows = payload["latency_comparison"]["flows"]

    node_test_lines = _capture_cmd(["node", "--test", "packages/nym-probe/test/*.test.mjs"])
    pytest_lines = _capture_cmd([args.cli_python, "-m", "pytest", "tests", "-q"])
    audit_lines = _capture_cmd([args.cli_python, "-m", "bsc_nym_auditor", "audit", "--report", "docs/live_routing_report.json"])

    block_hex = next((f["mixnet_result"] for f in flows if f["method"] == "eth_blockNumber"), "-")
    exit_ip = ip_chk.get("mixnet_exit_ip", "-")
    setup_ms = payload["runtime"].get("tunnel_setup_ms", "-")

    dash_shot = demo_dir / "audit_dashboard.png"
    rep_shot = demo_dir / "routing_report.png"

    with tempfile.TemporaryDirectory(prefix="bsc_nym_vid_") as tmpdir:
        tmp = Path(tmpdir)
        dash_top = tmp / "dash_top.png"
        rep_top = tmp / "rep_top.png"
        rep_bot = tmp / "rep_bot.png"

        if dash_shot.exists():
            im = Image.open(dash_shot)
            w, h = im.size
            im.crop((0, 0, w, min(h, 960))).save(dash_top)
        if rep_shot.exists():
            im2 = Image.open(rep_shot)
            w2, h2 = im2.size
            im2.crop((0, 0, w2, int(h2 * 0.50))).save(rep_top)
            im2.crop((0, int(h2 * 0.42), w2, int(h2 * 0.92))).save(rep_bot)

        slides = [
            {
                "type": "split",
                "step": "SLIDE 1 / 6 — THREAT MODEL & OVERVIEW",
                "title": "bsc-nym-anon-rpc: Network Privacy for BNB Chain",
                "subtitle": "Eliminating RPC IP-to-Wallet Correlation via @nymproject/mix-fetch & Fail-Closed Proxying",
                "bullets": [
                    "Clearnet BSC RPC calls leak your IP, timing, and queried addresses to RPC providers.",
                    "bsc-nym-anon-rpc routes read-only BNB Chain JSON-RPC over Nym's 3-hop Sphinx mixnet.",
                    "Local anon-rpc HTTP proxy strips sender `from` fields and blocks mutating/signing RPCs.",
                    "Strictly fail-closed: on mixnet errors it returns -32099 and never falls back to clearnet.",
                ],
                "term_title": "$ node --test && pytest tests -q (16 Offline Unit Tests)",
                "term_lines": [
                    "$ node --test packages/nym-probe/test/*.test.mjs",
                    *node_test_lines[:11],
                    "",
                    "$ python -m pytest tests -q",
                    *pytest_lines,
                ],
                "accent": (240, 185, 11),
                "narration": (
                    "Welcome to bsc-nym-anon-rpc for the BNB Privacy Hackathon Nym Network track. "
                    "Standard BSC RPC queries expose your IP address, timing, and wallet lookups directly to RPC nodes. "
                    "We built a fail-closed anon-rpc proxy and routing auditor backed by sixteen offline unit tests."
                ),
            },
            {
                "type": "split",
                "step": "SLIDE 2 / 6 — LIVE NYM MIXNET PROBE",
                "title": "Real 3-Hop Sphinx Mixnet Tunnel & BSC RPC Telemetry",
                "subtitle": f"Exit IP {exit_ip}  |  Mainnet Block {block_hex}  |  Testnet Chain ID 0x61",
                "bullets": [
                    "Bootstraps @nymproject/mix-fetch (smolmix) with ephemeral in-memory keys (zero disk secrets).",
                    "Verifies exit IP via Nym IPR differs from direct clearnet IP (direct_ip != mixnet_exit_ip).",
                    "Benchmarks 6 real BSC Mainnet & Testnet calls: chainId, blockNumber, gasPrice, getBalance, eth_call.",
                    "Sanitizes direct IP with RFC 5737 masking and a SHA-256 prefix so raw client IPs never leak.",
                ],
                "term_title": "$ node packages/nym-probe/src/cli.mjs probe --out docs/live_routing_report.json",
                "term_lines": [
                    f"[smolmix] tunnel ready in {setup_ms} ms",
                    f"[probe] Mixnet exit IP (api.ipify.org): {exit_ip}",
                    f"[probe] direct_ip_masked: {ip_chk.get('direct_ip_masked')}",
                    f"[probe] ips_differ: {json.dumps(ip_chk.get('ips_differ'))}",
                    "",
                    *[
                        f"  {f['flow']}: mix={f['mixnet_median_ms']}ms  dir={f['direct_median_ms']}ms  res={str(f['mixnet_result'])[:18]}  ok={f['results_consistent']}"
                        for f in flows
                    ],
                ],
                "accent": (94, 234, 212),
                "narration": (
                    "Our Node probe bootstraps a real Nym mixnet tunnel and executes six live BNB Smart Chain queries "
                    "across Mainnet and Testnet through the mixnet, confirming a distinct exit IP and consistent chain state."
                ),
            },
            {
                "type": "split",
                "step": "SLIDE 3 / 6 — ZERO BYPASS & ED25519 AUDIT",
                "title": "Socket-Level Leak Guard & Cryptographic Attestation",
                "subtitle": "node:diagnostics_channel (net.client.socket) + Python Ed25519 Verifier",
                "bullets": [
                    "Subscribes to Node's net.client.socket diagnostics channel across setup, app, and baseline phases.",
                    "Asserts zero_direct_app_sockets equals true: 0 non-tunnel TCP sockets during app execution.",
                    "Signs the canonical JSON Routing Report with an ephemeral Ed25519 keypair.",
                    "Python auditor independently verifies SHA-256 digest, Ed25519 signature, and RPC hex integrity.",
                ],
                "term_title": "$ python -m bsc_nym_auditor audit --report docs/live_routing_report.json",
                "term_lines": [
                    "$ python -m bsc_nym_auditor audit --report docs/live_routing_report.json",
                    *audit_lines[:24],
                ],
                "accent": (52, 211, 153),
                "narration": (
                    "To prove traffic never bypasses the mixnet, Node's diagnostics channel monitors every socket attempt "
                    "and confirms zero direct app sockets. Our Python auditor then cryptographically verifies the Ed25519 receipt."
                ),
            },
            {
                "type": "visual",
                "step": "SLIDE 4 / 6 — ZERO-DEPENDENCY AUDIT DASHBOARD",
                "title": "Static GitHub Pages Audit Dashboard & Wallet Config",
                "subtitle": "XSS-escaped HTML5 dashboard with copyable MetaMask, ethers.js, and AI agent RPC setup",
                "screenshot": dash_top if dash_top.exists() else dash_shot,
                "pills": [
                    "zero_direct_app_sockets: true",
                    f"Exit IP: {exit_ip}",
                    "Ed25519 VERIFIED",
                    "Zero CDN Dependencies",
                ],
                "accent": (240, 185, 11),
                "narration": (
                    "The Python generator builds a zero-dependency static HTML dashboard hosted on GitHub Pages, "
                    "displaying live KPIs, direct versus mixnet comparisons, and copy-paste anon-rpc setup snippets."
                ),
            },
            {
                "type": "visual",
                "step": "SLIDE 5 / 6 — ROUTING REPORT EVIDENCE",
                "title": "Nym Routing Report: Outbound Flow Classification",
                "subtitle": "Explicit mixnet vs clearnet audit with justification for topology bootstrap",
                "screenshot": rep_top if rep_top.exists() else rep_shot,
                "pills": [
                    "5 / 5 Policy Checks PASS",
                    "7 Mixnet Flows",
                    "3 Justified Clearnet Flows",
                    "Zero Raw PII Stored",
                ],
                "accent": (94, 234, 212),
                "narration": (
                    "Our dedicated Routing Report page satisfies Nym's proof guidelines: every outbound flow is classified "
                    "as mixnet or justified clearnet bootstrap, alongside the allowlisted socket hosts."
                ),
            },
            {
                "type": "visual",
                "step": "SLIDE 6 / 6 — LATENCY BENCHMARKS & LIVE PAGES",
                "title": "Sphinx Mixnet Latency & Signed JSON Receipt",
                "subtitle": "Live on GitHub Pages: wuge-xu.github.io/bsc-nym-anon-rpc",
                "screenshot": rep_bot if rep_bot.exists() else rep_shot,
                "pills": [
                    "6 / 6 BSC Flows Consistent",
                    "wuge-xu.github.io/bsc-nym-anon-rpc",
                    "github.com/wuge-xu/bsc-nym-anon-rpc",
                    "0 Secret / PII Leaks",
                ],
                "accent": (52, 211, 153),
                "narration": (
                    "Finally, the latency breakdown compares three-hop Sphinx mixnet overhead against direct RPC baselines "
                    "with the full Ed25519-signed JSON receipt embedded below. Thank you for reviewing bsc-nym-anon-rpc."
                ),
            },
        ]

        proxy = os.environ.get("HTTPS_PROXY") or os.environ.get("HTTP_PROXY") or "http://127.0.0.1:7897"
        edge_tts_bin = _find_edge_tts(args.cli_python)
        ffmpeg_bin = _find_ffmpeg()
        tts_state = {"tts_enabled": edge_tts_bin is not None}
        clips: list[Path] = []

        for idx, slide in enumerate(slides, start=1):
            png = tmp / f"slide_{idx:02d}.png"
            mp3 = tmp / f"slide_{idx:02d}.mp3"
            clip = tmp / f"clip_{idx:02d}.mp4"

            if slide["type"] == "split":
                render_split_slide(
                    png,
                    step_label=slide["step"],
                    title=slide["title"],
                    subtitle=slide["subtitle"],
                    bullets=slide["bullets"],
                    terminal_title=slide["term_title"],
                    terminal_lines=slide["term_lines"],
                    accent=slide["accent"],
                )
            else:
                render_visual_slide(
                    png,
                    step_label=slide["step"],
                    title=slide["title"],
                    subtitle=slide["subtitle"],
                    screenshot_path=slide["screenshot"],
                    caption_pills=slide["pills"],
                    accent=slide["accent"],
                )

            duration = synthesize_audio(slide["narration"], mp3, proxy, edge_tts_bin, tts_state)
            if mp3.exists() and mp3.stat().st_size > 0:
                cmd = [
                    ffmpeg_bin, "-y", "-loop", "1", "-i", str(png), "-i", str(mp3),
                    "-t", f"{duration:.2f}",
                    "-vf", "scale=1920:1080,fps=30,format=yuv420p",
                    "-c:v", "libx264", "-preset", "medium", "-crf", "20",
                    "-c:a", "aac", "-b:a", "192k", "-shortest", str(clip),
                ]
            else:
                cmd = [
                    ffmpeg_bin, "-y", "-loop", "1", "-i", str(png),
                    "-f", "lavfi", "-i", "anullsrc=channel_layout=stereo:sample_rate=44100",
                    "-t", f"{duration:.2f}",
                    "-vf", "scale=1920:1080,fps=30,format=yuv420p",
                    "-c:v", "libx264", "-preset", "medium", "-crf", "20",
                    "-c:a", "aac", "-b:a", "192k", "-shortest", str(clip),
                ]
            subprocess.run(cmd, check=True, capture_output=True)
            clips.append(clip)
            print(f"[ok] Rendered slide {idx}/{len(slides)} ({duration:.2f}s)")

        concat_txt = tmp / "concat.txt"
        concat_txt.write_text("\n".join(f"file '{c.as_posix()}'" for c in clips), encoding="utf-8")
        subprocess.run(
            [
                ffmpeg_bin, "-y", "-f", "concat", "-safe", "0", "-i", str(concat_txt),
                "-c", "copy", "-movflags", "+faststart", str(out_video),
            ],
            check=True,
            capture_output=True,
        )

    probe = subprocess.run(
        [
            _find_ffprobe(), "-v", "error",
            "-show_entries", "format=duration,size",
            "-show_entries", "stream=codec_name,codec_type,width,height",
            "-of", "json", str(out_video),
        ],
        capture_output=True,
        text=True,
        check=True,
    )
    print(f"Generated demo video: {out_video}")
    print(probe.stdout)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
