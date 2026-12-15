from functions.supervisors import prepare_company_email_lookups


if __name__ == "__main__":
    count = prepare_company_email_lookups()
    noun = "företagsinloggning" if count == 1 else "företagsinloggningar"
    print(f"Uppdaterade e-postuppslag för {count} {noun}.")


# Copyright (c) Liam Suorsa and Mika Suorsa
