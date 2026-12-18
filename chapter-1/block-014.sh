export AWS_REGION=ap-south-1
export KK_ENVIRONMENT=sandbox
python3 kk_env_check.py --json "./reports/env-check-$(date +%Y%m%d).json"
