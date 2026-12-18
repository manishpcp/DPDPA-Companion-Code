pip install pyyaml            # optional: pip install openpyxl for --xlsx
python3 crosswalk.py --input crosswalk.yaml --outdir crosswalk_out --strict --xlsx
# exit 0 = ok, 1 = validation errors, 2 = --strict and gaps or warnings found
