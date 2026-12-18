export AWS_REGION=ap-south-1
export REPORT_BUCKET="$(terraform output -raw reporting_bucket)"
export CUR_DATABASE="<glue database created for CUR>"
export CUR_TABLE="<cur table name>"
./export_exposure_data.sh
