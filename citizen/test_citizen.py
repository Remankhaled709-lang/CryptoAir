
from citizen.zero_knowledge import (
    Q,
    generate_holder_keys,
    generate_commitment,
    generate_challenge,
    calculate_response,
    verify_proof
)


def test_valid_citizen():

    x, y = generate_holder_keys()
    r, t = generate_commitment()
    c = generate_challenge()

    s = calculate_response(x, r, c)

    result = verify_proof(y, t, c, s)

    assert result is True

    print("TEST 1: Valid citizen - PASSED")


def test_wrong_private_key():

    x, y = generate_holder_keys()

    wrong_key = (x % (Q - 1)) + 1

    r, t = generate_commitment()
    c = generate_challenge()

    s = calculate_response(wrong_key, r, c)

    result = verify_proof(y, t, c, s)

    assert result is False

    print("TEST 2: Wrong private key - REJECTED")


def test_replay_attack():

    x, y = generate_holder_keys()
    r, t = generate_commitment()

    old_c = generate_challenge()
    old_s = calculate_response(x, r, old_c)

    new_c = (old_c % (Q - 1)) + 1

    result = verify_proof(y, t, new_c, old_s)

    assert result is False

    print("TEST 3: Replayed response - REJECTED")


if __name__ == "__main__":

    test_valid_citizen()
    test_wrong_private_key()
    test_replay_attack()

    print("\nAll tests passed successfully")
