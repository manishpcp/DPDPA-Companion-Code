python vendor_register.py score --input vendors.csv --output vendors_scored.csv --strict
python vendor_register.py shadow --register vendors.csv --billing cur_marketplace.csv \
    --vendor-col product_product_name --cost-col line_item_unblended_cost
export AWS_REGION=ap-south-1
export VENDOR_REGISTER_BUCKET="${REGISTER_BUCKET}"
export VENDOR_REGISTER_KMS_KEY_ID="${REGISTER_KMS_KEY_ID}"
python vendor_register.py upload --file vendors_scored.csv
