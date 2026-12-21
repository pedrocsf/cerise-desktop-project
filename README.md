<div align="center">

<img src="virtual_machine/maltrace-icon.svg" alt="Maltrace logo" width="128" height="128" />

# Maltrace (Demo Branch)

### Presentation and walkthrough mode for the Maltrace dynamic malware analysis sandbox.

**Explore the full Maltrace dashboard, 10 prepared attack batches, OCSF verdicts, MITRE ATT&CK mapping, and LaTeX/PDF report generation without detonating live malware.**

[![Python](https://img.shields.io/badge/Python-3-3776ab?style=flat-square&logo=python&logoColor=white)](https://www.python.org/)
[![C](https://img.shields.io/badge/C-host_agents-00599c?style=flat-square&logo=c&logoColor=white)](#repository-layout)
[![QEMU](https://img.shields.io/badge/QEMU-VM_Screen-ff6600?style=flat-square&logo=qemu&logoColor=white)](#vm-screen)
[![LLMs](https://img.shields.io/badge/LLM-Ollama_%7C_OpenAI_%7C_Gemini_%7C_Claude-0f172a?style=flat-square)](#usage)
[![License](https://img.shields.io/badge/license-PolyForm_Noncommercial-1d4ed8?style=flat-square)](LICENSE)

[Quick start](#quick-start) · [What the demo includes](#what-the-demo-includes) · [Usage](#usage) · [VM Screen](#vm-screen) · [Repository layout](#repository-layout) · [Safety notes](#safety-notes) · [License](#license)

</div>

<br />

<div align="center">
<img src="docs/assets/dashboard.png" alt="Maltrace dashboard in demo mode, showing the VM Screen tab, the batch history and the analyst chat" width="900" />
</div>

<br />

This branch contains the trimmed **demo** version of Maltrace, built for live talks and walkthroughs without requiring live malware telemetry or a populated vector store. For the complete production sandbox (Linux guest eBPF sensors, Android eBPF/AVD sandbox, RAG fact sheets and indexer), check out the `main` branch.

## Quick start

Start the dashboard in demo mode (using a Python environment that has `chromadb`, `sentence-transformers`, `rank-bm25`, and `tqdm` installed, as `log_watcher.py` imports them at module load time):

```sh
cd virtual_machine
MALTRACE_DEMO=1 ../venv/bin/python3 pipeline_web.py
```

Then open `http://127.0.0.1:8080`.

To expose the dashboard on a local network during a presentation, set `MALTRACE_WEB_HOST=0.0.0.0`. To enable the embedded host terminal (`ttyd` on `127.0.0.1:7682`), set `MALTRACE_TTYD=1`.

Stop the server along with its `websockify` and `ttyd` child processes:

```sh
pkill -f "[p]ipeline_web.py"; pkill -f "[w]ebsockify"; pkill -f "[t]tyd.*7682"
```

## What the demo includes

- **10 seeded main batches (7 `THREAT`, 2 `SUSPICIOUS`, 1 `SAFE`):**
  - Batches 1–7 walk through a TeamTNT-style Linux cryptojacking chain (baseline noise, sensitive file access, `setresuid` privilege escalation, `memfd` fileless execution, C2 beaconing, Docker socket probing, and log tampering).
  - Batch 8 shows active sensor tampering (`SIGKILL` against `bpftrace` sensors with `SENSOR HEALTH WARNING`).
  - Batch 9 shows forged telemetry frames rejected by HMAC/counter authentication (`TELEMETRY AUTHENTICATION WARNING`).
  - Batch 10 replays real detonation telemetry from `Ransomware.Rex` (ELF32 Go binary with `chmod` + `nohup` execution from `/tmp` and process-attributed DNS queries).
- **2 seeded External Log batches:** isolated parallel analysis examples (one ransomware threat with AbuseIPDB/VirusTotal reputation hits, one benign nightly backup job).
- **Formal OCSF/Sigma classification:** structured `VERDICT` (`SAFE`, `SUSPICIOUS`, `THREAT`, `UNKNOWN`), `SEVERITY` (1–5 with OCSF labels), and deterministic `CONFIDENCE` (`LOW`/`MEDIUM`/`HIGH`).
- **MITRE ATT&CK toggle:** switching ATT&CK mapping on/off in **⚙ Configure** swaps prepared ATT&CK technique variants (validated against the offline `mitre_attack/` Enterprise and Mobile indexes) across all demo batches in real time.
- **Per-batch and consolidated Final Reports (LaTeX / PDF):** download or preview `.pdf` and `.tex` reports for any completed batch or generate the consolidated Final Report covering all flagged batches (requires `pdflatex` on the host for PDF compilation).
- **Pre-populated analyst chat:** summarizes the incident chain, sensor tampering, and `Ransomware.Rex` findings.
- **Real VM Screen:** the noVNC framebuffer, Start/Stop VM controls, file upload into `virtual_machine/vm_shared/`, and Quick VM Settings operate against the real host `vm_controller`.

## Usage

The dashboard provides four tabs:

| Tab | What it does |
|---|---|
| **Dashboard** | Seeded events per source and port, events over time, sensor health strip, and the batch sidebar with severity dots and Final Report controls. |
| **Batch Detail** | Raw telemetry events, RAG category and confidence, OCSF classification badges, LLM analysis, External Search block, and PDF/Preview/LaTeX export buttons. |
| **VM Screen** | Embedded noVNC framebuffer, Start/Stop VM, fullscreen toggle, file upload into `virtual_machine/vm_shared/`, and Quick VM Settings (RAM, vCPUs, disk resize, detonation mode, module lockdown). |
| **External Logs** | Inspect the two seeded external batches or analyze additional logs pasted or loaded from a file. |

Open **⚙ Configure** to switch LLM providers (Ollama, OpenAI-compatible, Claude), configure External Search (AbuseIPDB / VirusTotal), or toggle MITRE ATT&CK mapping. Before re-analyzing a batch or sending new chat prompts, select an installed model in **⚙ Configure**.

## VM Screen

The VM Screen tab requires `websockify`, a local clone of [noVNC](https://github.com/novnc/noVNC) at `virtual_machine/novnc`, and a configured QEMU disk image path in `virtual_machine/vm_controller.c` (plus optional `ttyd` and `libguestfs-tools`). CPU/memory telemetry charts are hidden while `MALTRACE_DEMO=1` is active.

## Repository layout

```
virtual_machine/          pipeline_web.py, dashboard.html, icons, host C agents
                          (vm_controller, host_listener, supervisor_listener,
                          frame_auth.h), and vm_shared/
android_sandbox/          Android sandbox domain, data and presentation modules
                          imported by pipeline_web.py
mitre_attack/             offline ATT&CK Enterprise and Mobile technique indexes
docs/assets/              dashboard preview screenshot
batch_digest.py           telemetry parsers, baseline filtering and batch digests
batch_classification.py   OCSF/Sigma verdict, severity and confidence rules
final_report.py           consolidated run report aggregation and synthesis
report_pdf.py             hardened LaTeX rendering and pdflatex PDF builder
log_watcher.py            RAG retriever, HyDE and prompt templates
attack_mapping.py         offline ATT&CK technique ID validation
search_enrichment.py      AbuseIPDB and VirusTotal reputation lookups
llama.py                  local Ollama client helper
tests/                    Python unit tests and frame_auth_test.c
```

## Safety notes

By default the dashboard and `websockify` bind to `127.0.0.1` (`8080` and `6080`) and the host terminal (`ttyd` on `7682`) is disabled unless `MALTRACE_TTYD=1` is set. Avoid binding the dashboard to untrusted networks without external access control, as the VNC bridge gives interactive control of the VM.

## License

Released under the [PolyForm Noncommercial License 1.0.0](LICENSE). You may use, study and modify Maltrace for noncommercial purposes such as research, but not for commercial or profit-oriented use.
