# NERO OSINT

Public-source OSINT toolkit written in Python. Use only for lawful research and systems you are authorized to inspect.

## Requirements
- Python 3.9+
- Standard library only for core features
- Optional Pillow for local image EXIF: `python -m pip install pillow`

## Run
```bash
python3 nero_osint.py
```

On Windows:
```powershell
py -3 nero_osint.py
```

## CLI examples
```bash
python3 nero_osint.py --username example
python3 nero_osint.py --domain example.com
python3 nero_osint.py --ip 8.8.8.8
python3 nero_osint.py --email example@example.com
python3 nero_osint.py --web https://example.com
python3 nero_osint.py --tls example.com
```

JSON reports are saved in `nero_reports/`.

## Scope and limitations
- Username checks are basic public profile URL checks. HTTP status codes are not proof of identity or account ownership.
- Email checks validate syntax and public MX records only; they do not verify a mailbox or identify its owner.
- Phone mode normalizes input only. It does not perform subscriber lookup, tracking, or identity discovery.
- Website technology hints are heuristic and may be wrong.
- Image metadata is inspected locally; the image is not uploaded.

Respect website terms, rate limits, privacy, and applicable law.
