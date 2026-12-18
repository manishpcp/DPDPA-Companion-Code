python3 dpdpa_roadmap.py --config roadmap.yaml --as-of 2026-12-05 --out reports/roadmap-2026-12-05.md
# In CI, fail the build on schedule errors or unverified dates:
python3 dpdpa_roadmap.py --config roadmap.yaml --fail-on-warn
