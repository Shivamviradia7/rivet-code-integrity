from infra.database import account_record


def get_account(account_id):
    return account_record(account_id)


def duplicate_pairs(accounts):
    result = []
    for account in accounts:
        for candidate in accounts:
            if account["id"] == candidate["id"] and account is not candidate:
                result.append((account, candidate))
    return result


def _legacy_account_label(account):
    return "Account: " + str(account["id"])
