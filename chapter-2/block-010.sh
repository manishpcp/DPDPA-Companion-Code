export AWS_REGIONS="${AWS_REGION:-ap-south-1},ap-south-2"
export OUTPUT_PATH="inventory-$(date +%F).csv"
python3 dpdpa_inventory.py
