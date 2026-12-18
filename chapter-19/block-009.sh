export AWS_REGION=ap-south-1
export REGISTER_TABLE="$(terraform -chdir=example output -raw register_table)"
python3 modules/exemption-register/src/exemption_register.py list --status active
python3 modules/exemption-register/src/exemption_register.py check      # exit 1 on findings
python3 modules/exemption-register/src/exemption_register.py revoke --id EX-2027-XXXXXXXX --reason "Case closed"
