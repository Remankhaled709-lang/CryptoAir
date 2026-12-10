try:
    from citizen.zero_knowledge import (
        calculate_response,
        generate_challenge,
        generate_commitment,
        generate_holder_keys,
        verify_proof,
    )
except ImportError:
    from zero_knowledge import (
        calculate_response,
        generate_challenge,
        generate_commitment,
        generate_holder_keys,
        verify_proof,
    )


def authenticate_citizen():
    print("=== CRYPTOPASSPORT ===")
    print("=== CITIZEN PORTAL ===")

    x, y = generate_holder_keys()
    print("\nCitizen registered successfully")
    print("Public key:", y)
    print("Private key: [HIDDEN]")

    r, t = generate_commitment()
    print("\nCommitment sent:", t)

    c = generate_challenge()
    print("Airport challenge:", c)

    s = calculate_response(x, r, c)
    print("Citizen response:", s)

    result = verify_proof(y, t, c, s)
    if result:
        print("\nACCESS GRANTED")
        print("Identity successfully authenticated")
    else:
        print("\nACCESS DENIED")
        print("Authentication failed")
    return result


if __name__ == "__main__":
    authenticate_citizen()