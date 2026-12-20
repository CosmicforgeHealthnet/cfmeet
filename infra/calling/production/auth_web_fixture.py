"""OTP access for the isolated production Chromium account, through the approved VPS workflow."""

import re
import sys

import app_acceptance
import controlled_otp


def fixture_email(run_id):
    if not re.fullmatch(r'[0-9]{1,20}', run_id):
        raise ValueError('Invalid production run ID')
    return 'cfmeet_auth_web_' + run_id + '@example.invalid'


if __name__ == '__main__':
    # The caller captures this only after the actual browser requested a code.
    # The helper only replaces an issued code for this run's controlled account.
    print(app_acceptance.controlled_code(controlled_otp.hashed_key(fixture_email(sys.argv[1]))))
