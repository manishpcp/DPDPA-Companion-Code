MAIN_PHASE_DATE="2027-05-13"   # planning date. Verify against the notification.
echo "Days to main phase: $(( ( $(date -d "${MAIN_PHASE_DATE}" +%s) - $(date +%s) ) / 86400 ))"
