pip install numpy pyyaml boto3
python penalty_exposure_model.py --config assumptions.yaml --outdir out --sensitivity
# With AWS integrations:
export AWS_REGION=ap-south-1
export REPORT_BUCKET="$(terraform output -raw reporting_bucket)"
python penalty_exposure_model.py --config assumptions.yaml --outdir out \
    --sensitivity --use-security-hub --upload-s3
