export AWS_REGION="${AWS_REGION:-ap-south-1}"
export GLUE_DATABASES="${GLUE_DB}"
export ROPA_OUTPUT_CSV="ropa_draft_$(date +%Y%m%d).csv"
python3 ropa_builder.py
