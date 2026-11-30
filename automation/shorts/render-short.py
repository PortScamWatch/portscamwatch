import argparse
import json
import os
import random
import re
import shutil
import subprocess
import sys
import textwrap
from pathlib import Path

WIDTH = 1080
HEIGHT = 1920
FPS = 30


def find_ffmpeg() -> str:
    env_bin = os.environ.get("FFMPEG_PATH")
    if env_bin and Path(env_bin).exists():
        return env_bin
    system_bin = shutil.which("ffmpeg")
    if system_bin:
        return system_bin
    repo_root = Path(__file__).resolve().parents[2]
    bundled = repo_root / "node_modules" / "ffmpeg-static" / ("ffmpeg.exe" if os.name == "nt" else "ffmpeg")
    if bundled.exists():
        return str(bundled)
    raise RuntimeError("ffmpeg binary not found in PATH or node_modules/ffmpeg-static")


def probe_duration_seconds(ffmpeg_bin: str, media_path: Path) -> float:
    proc = subprocess.run(
        [ffmpeg_bin, "-i", str(media_path)],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    match = re.search(r"Duration:\s*(\d+):(\d+):(\d+(?:\.\d+)?)", proc.stderr)
    if not match:
        return 25.0
    hours, mins, secs = int(match.group(1)), int(match.group(2)), float(match.group(3))
    return max(3.0, hours * 3600 + mins * 60 + secs)


def parse_srt_timestamp(raw: str) -> float:
    m = re.match(r"(\d{2}):(\d{2}):(\d{2})[,.](\d{3})", raw.strip())
    if not m:
        return 0.0
    h, mn, s, ms = int(m.group(1)), int(m.group(2)), int(m.group(3)), int(m.group(4))
    return h * 3600 + mn * 60 + s + ms / 1000.0


def format_ass_time(seconds: float) -> str:
    total_cs = max(0, int(round(seconds * 100)))
    cs = total_cs % 100
    total_s = total_cs // 100
    s = total_s % 60
    total_m = total_s // 60
    m = total_m % 60
    h = total_m // 60
    return f"{h}:{m:02d}:{s:02d}.{cs:02d}"


def format_srt_time(seconds: float) -> str:
    total_ms = max(0, int(round(seconds * 1000)))
    ms = total_ms % 1000
    total_s = total_ms // 1000
    s = total_s % 60
    total_m = total_s // 60
    m = total_m % 60
    h = total_m // 60
    return f"{h:02d}:{m:02d}:{s:02d},{ms:03d}"


def chunk_caption_cues(raw_srt_text: str, total_dur: float, max_words: int = 4) -> list[tuple[float, float, str]]:
    blocks = re.split(r"\r?\n\s*\r?\n", raw_srt_text.strip())
    chunks: list[tuple[float, float, str]] = []

    for block in blocks:
        lines = [ln.strip() for ln in block.splitlines() if ln.strip()]
        if len(lines) < 2:
            continue
        time_line = lines[1] if "-->" in lines[1] else (lines[0] if "-->" in lines[0] else "")
        if "-->" not in time_line:
            continue
        start_raw, end_raw = time_line.split("-->", 1)
        start_s = parse_srt_timestamp(start_raw)
        end_s = max(start_s + 0.25, parse_srt_timestamp(end_raw))
        text_idx = lines.index(time_line) + 1
        cue_text = " ".join(lines[text_idx:]).strip()
        words = cue_text.split()
        if not words:
            continue

        if len(words) <= max_words:
            chunks.append((start_s, end_s, cue_text))
        else:
            groups = [words[i : i + max_words] for i in range(0, len(words), max_words)]
            span = (end_s - start_s) / len(groups)
            for idx, group in enumerate(groups):
                c_start = start_s + idx * span
                c_end = start_s + (idx + 1) * span
                chunks.append((c_start, c_end, " ".join(group)))

    if not chunks:
        return [(0.2, max(1.5, total_dur - 0.5), "Verify GTA 6 alerts at portscamwatch.com")]

    return chunks


def ass_escape(text: str) -> str:
    return (
        str(text)
        .replace("\\", "\u29f5")
        .replace("{", "(")
        .replace("}", ")")
        .replace("\r\n", "\n")
        .replace("\n", "\\N")
    )


def choose_fonts() -> tuple[str, str]:
    if os.name == "nt":
        return ("Segoe UI", "Consolas")
    return ("DejaVu Sans", "DejaVu Sans Mono")


def build_ass_script(payload: dict, cues: list[tuple[float, float, str]], total_dur: float) -> str:
    sans_font, mono_font = choose_fonts()
    end_ass = format_ass_time(total_dur)
    severity = str(payload.get("severity", "CRITICAL")).upper()
    is_crit = severity == "CRITICAL"
    pill_color = "&H00A5A5FC" if is_crit else "&H004DFCD3"

    headline_lines = textwrap.wrap(str(payload.get("headline", "GTA 6 Malware Campaign")), width=30)[:2]
    headline_ass = "\\N".join(ass_escape(line) for line in headline_lines)

    vendor_label = ass_escape(str(payload.get("vendorLabel", "Security Vendor Advisory")))
    malware_family = ass_escape(str(payload.get("malwareFamily", "Infostealer")))
    top_iocs = [str(x) for x in payload.get("topIocs", [])[:3]] or [str(payload.get("primaryIndicator", ""))]
    wrapped_iocs = []
    for ioc in top_iocs:
        wrapped = textwrap.wrap(ioc, width=32)[:2]
        wrapped_iocs.extend(wrapped)
    ioc_block_ass = "\\N".join(f"• {ass_escape(line)}" for line in wrapped_iocs[:5])

    header = f"""[Script Info]
ScriptType: v4.00+
PlayResX: {WIDTH}
PlayResY: {HEIGHT}
WrapStyle: 1
ScaledBorderAndShadow: yes

[V4+ Styles]
Format: Name, Fontname, Fontsize, PrimaryColour, SecondaryColour, OutlineColour, BackColour, Bold, Italic, Underline, StrikeOut, ScaleX, ScaleY, Spacing, Angle, BorderStyle, Outline, Shadow, Alignment, MarginL, MarginR, MarginV, Encoding
Style: HudBadge,{sans_font},34,{pill_color},&H00FFFFFF,&H00000000,&H00000000,-1,0,0,0,100,100,1,0,1,2,0,8,90,90,155,1
Style: HudTitle,{sans_font},50,&H00F9F5F1,&H00FFFFFF,&H00000000,&H00000000,-1,0,0,0,100,100,0,0,1,2,0,8,85,85,220,1
Style: HudMeta,{mono_font},28,&H00F8BD38,&H00FFFFFF,&H00000000,&H00000000,-1,0,0,0,100,100,0,0,1,1,0,8,85,85,365,1
Style: IocLabel,{mono_font},26,&H00B8A394,&H00FFFFFF,&H00000000,&H00000000,-1,0,0,0,100,100,1,0,1,1,0,7,95,155,515,1
Style: IocBody,{mono_font},34,&H00FAF8F1,&H00FFFFFF,&H00000000,&H00000000,-1,0,0,0,100,100,0,0,1,2,0,7,95,155,575,1
Style: FamilyTag,{sans_font},28,&H00E1D5CB,&H00FFFFFF,&H00000000,&H00000000,0,0,0,0,100,100,0,0,1,1,0,7,95,155,865,1
Style: Caption,{sans_font},60,&H00FFFFFF,&H00FFFFFF,&H00000000,&H80000000,-1,0,0,0,100,100,0,0,1,4.5,2,2,75,145,575,1
Style: Footer,{mono_font},34,&H00F8BD38,&H00FFFFFF,&H00000000,&H00000000,-1,0,0,0,100,100,0,0,1,2,0,2,75,145,425,1

[Events]
Format: Layer, Start, End, Style, Name, MarginL, MarginR, MarginV, Effect, Text
Dialogue: 1,0:00:00.00,{end_ass},HudBadge,,0,0,0,,GTA 6 MALWARE ALERT · {ass_escape(severity)}
Dialogue: 1,0:00:00.00,{end_ass},HudTitle,,0,0,0,,{headline_ass}
Dialogue: 1,0:00:00.00,{end_ass},HudMeta,,0,0,0,,SOURCE: {vendor_label}
Dialogue: 1,0:00:00.00,{end_ass},IocLabel,,0,0,0,,DOCUMENTED DEFANGED INDICATORS
Dialogue: 1,0:00:00.00,{end_ass},IocBody,,0,0,0,,{ioc_block_ass}
Dialogue: 1,0:00:00.00,{end_ass},FamilyTag,,0,0,0,,Family: {malware_family}
Dialogue: 1,0:00:00.00,{end_ass},Footer,,0,0,0,,Verify hashes free · {ass_escape(str(payload.get("footerCta", "portscamwatch.com")))}
"""

    caption_lines = []
    for c_start, c_end, txt in cues:
        s_str = format_ass_time(c_start)
        e_str = format_ass_time(min(total_dur, c_end))
        caption_lines.append(f"Dialogue: 2,{s_str},{e_str},Caption,,0,0,0,,{ass_escape(txt)}")

    return header + "\n".join(caption_lines) + "\n"


def main() -> None:
    parser = argparse.ArgumentParser(description="Render 1080x1920 PortScamWatch Short MP4")
    parser.add_argument("--input", required=True, help="Path to render-input.json")
    parser.add_argument("--output", required=True, help="Output MP4 path")
    parser.add_argument("--voice", default=os.environ.get("SHORTS_VOICE", "en-US-AndrewNeural"))
    args = parser.parse_args()

    input_path = Path(args.input).resolve()
    output_path = Path(args.output).resolve()
    work_dir = output_path.parent
    work_dir.mkdir(parents=True, exist_ok=True)

    payload = json.loads(input_path.read_text(encoding="utf-8"))
    ffmpeg_bin = find_ffmpeg()

    voice_mp3 = work_dir / "voice.mp3"
    raw_srt = work_dir / "raw_captions.srt"
    clean_srt = work_dir / "captions.srt"
    ass_path = work_dir / "overlay.ass"

    # 1. Generate neural voiceover + synced word/phrase subtitles via edge-tts
    # Force aiohttp ThreadedResolver so environments with aiodns (e.g. Windows) resolve DNS cleanly.
    edge_runner = (
        "import aiohttp.resolver, aiohttp.connector, edge_tts.cli, sys; "
        "aiohttp.resolver.DefaultResolver = aiohttp.resolver.ThreadedResolver; "
        "aiohttp.connector.DefaultResolver = aiohttp.resolver.ThreadedResolver; "
        "sys.argv = ['edge-tts', '--voice', sys.argv[1], '--rate=+8%', '--no-progress', "
        "'--text', sys.argv[2], '--write-media', sys.argv[3], '--write-subtitles', sys.argv[4]]; "
        "edge_tts.cli.main()"
    )
    subprocess.run(
        [
            sys.executable,
            "-c",
            edge_runner,
            args.voice,
            payload["spokenScript"],
            str(voice_mp3),
            str(raw_srt),
        ],
        check=True,
    )

    voice_dur = probe_duration_seconds(ffmpeg_bin, voice_mp3)
    total_dur = round(voice_dur + 0.8, 2)

    raw_srt_text = raw_srt.read_text(encoding="utf-8", errors="replace") if raw_srt.exists() else ""
    cues = chunk_caption_cues(raw_srt_text, voice_dur, max_words=4)

    clean_srt_blocks = []
    for idx, (s_s, e_s, txt) in enumerate(cues, start=1):
        clean_srt_blocks.append(f"{idx}\n{format_srt_time(s_s)} --> {format_srt_time(e_s)}\n{txt}\n")
    clean_srt.write_text("\n".join(clean_srt_blocks), encoding="utf-8")

    ass_content = build_ass_script(payload, cues, total_dur)
    ass_path.write_text(ass_content, encoding="utf-8")

    # 2. Pick random background MP3 from automation/shorts/music/ or synthesize ambient synth pad
    music_dir = Path(__file__).resolve().parent / "music"
    music_files = sorted(p for p in music_dir.glob("*.mp3") if p.is_file()) if music_dir.exists() else []
    selected_bg = random.choice(music_files) if music_files else None

    is_critical = str(payload.get("severity", "CRITICAL")).upper() == "CRITICAL"
    accent_hex = "0xef4444" if is_critical else "0xf59e0b"

    vf_chain = ",".join(
        [
            # Subtle dark panels and animated top/bottom progress bars inside mobile Shorts safe zone
            f"drawbox=x=60:y=130:w=960:h=305:color=#111827@0.92:t=fill",
            f"drawbox=x=60:y=130:w=960:h=305:color={accent_hex}@0.65:t=3",
            f"drawbox=x=60:y=485:w=880:h=465:color=#111827@0.95:t=fill",
            f"drawbox=x=60:y=485:w=880:h=465:color=#38bdf8@0.55:t=2",
            f"drawbox=x=60:y=1425:w=880:h=82:color=#111827@0.92:t=fill",
            f"drawbox=x=60:y=1425:w=880:h=82:color=#38bdf8@0.50:t=2",
            f"drawbox=x=0:y=0:w=iw:h=10:color=#1e293b@1.0:t=fill",
            f"drawbox=x=0:y=0:w='iw*min(1,t/{total_dur})':h=10:color=#38bdf8@0.95:t=fill",
            f"drawbox=x=0:y=1910:w=iw:h=10:color=#1e293b@1.0:t=fill",
            f"drawbox=x=0:y=1910:w='iw*min(1,t/{total_dur})':h=10:color={accent_hex}@0.95:t=fill",
            f"ass={ass_path.name}",
        ]
    )

    fade_start = max(0.2, total_dur - 1.0)
    if selected_bg is not None:
        bg_input_args = ["-stream_loop", "-1", "-i", str(selected_bg)]
        bg_filter = f"[2:a]atrim=0:{total_dur},volume=0.15,afade=t=in:st=0:d=0.6,afade=t=out:st={fade_start}:d=1.0[bg]"
    else:
        # Clean zero-asset dark ambient pad (A-minor chord harmonics, low-pass filtered at subtle gain)
        synth_expr = (
            "0.22*(sin(2*PI*110*t)+0.65*sin(2*PI*164.81*t)+0.55*sin(2*PI*220*t)+0.4*sin(2*PI*329.63*t))"
        )
        bg_input_args = ["-f", "lavfi", "-t", str(total_dur), "-i", f"aevalsrc={synth_expr}:s=44100:c=mono"]
        bg_filter = (
            f"[2:a]aformat=channel_layouts=stereo,lowpass=f=520,volume=0.12,afade=t=in:st=0:d=0.8,afade=t=out:st={fade_start}:d=1.0[bg]"
        )

    filter_complex = (
        f"[0:v]{vf_chain}[vout];"
        f"[1:a]apad=whole_dur={total_dur},volume=1.08[vo];"
        f"{bg_filter};"
        f"[vo][bg]amix=inputs=2:duration=first:dropout_transition=0:normalize=0[aout]"
    )

    cmd = [
        ffmpeg_bin,
        "-y",
        "-f",
        "lavfi",
        "-i",
        f"color=c=#0b1120:s={WIDTH}x{HEIGHT}:r={FPS}:d={total_dur}",
        "-i",
        str(voice_mp3),
        *bg_input_args,
        "-filter_complex",
        filter_complex,
        "-map",
        "[vout]",
        "-map",
        "[aout]",
        "-t",
        str(total_dur),
        "-c:v",
        "libx264",
        "-pix_fmt",
        "yuv420p",
        "-preset",
        "medium",
        "-crf",
        "21",
        "-c:a",
        "aac",
        "-b:a",
        "192k",
        "-ar",
        "44100",
        "-ac",
        "2",
        "-movflags",
        "+faststart",
        str(output_path),
    ]

    subprocess.run(cmd, cwd=str(work_dir), check=True)
    print(f"[render] Rendered {output_path} ({WIDTH}x{HEIGHT}, {total_dur:.1f}s)")


if __name__ == "__main__":
    main()
