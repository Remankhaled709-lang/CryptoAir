import secrets

# Educational cryptographic parameters
# RFC 3526 Group 14 - 2048-bit prime

P = int(
    "FFFFFFFFFFFFFFFFC90FDAA22168C234"
    "C4C6628B80DC1CD129024E088A67CC74"
    "020BBEA63B139B22514A08798E3404DD"
    "EF9519B3CD3A431B302B0A6DF25F1437"
    "4FE1356D6D51C245E485B576625E7EC6"
    "F44C42E9A637ED6B0BFF5CB6F406B7ED"
    "EE386BFB5A899FA5AE9F24117C4B1FE6"
    "49286651ECE45B3DC2007CB8A163BF05"
    "98DA48361C55D39A69163FA8FD24CF5F"
    "83655D23DCA3AD961C62F356208552BB"
    "9ED529077096966D670C354E4ABC9804"
    "F1746C08CA18217C32905E462E36CE3B"
    "E39E772C180E86039B2783A2EC07A28F"
    "B5C55DF06F4C52C9DE2BCBF695581718"
    "3995497CEA956AE515D2261898FA0510"
    "15728E5A8AACAA68FFFFFFFFFFFFFFFF",
    16,
)

Q = (P - 1) // 2

G = 2


# Generate citizen's private and public keys
def generate_holder_keys():
    x = secrets.randbelow(Q - 1) + 1
    y = pow(G, x, P)
    return x, y


# Generate a random nonce and commitment
def generate_commitment():
    r = secrets.randbelow(Q - 1) + 1
    t = pow(G, r, P)
    return r, t


# Generate a random challenge (for testing)
def generate_challenge():
    c = secrets.randbelow(Q - 1) + 1
    return c


# Calculate the citizen's response
def calculate_response(x, r, c):
    s = (r + c * x) % Q
    return s


# Verify the Zero-Knowledge Proof
def verify_proof(y, t, c, s):
    if not (1 < y < P and 1 < t < P):
        return False

    if pow(y, Q, P) != 1:
        return False

    if pow(t, Q, P) != 1:
        return False

    if not (1 <= c < Q and 0 <= s < Q):
        return False

    left = pow(G, s, P)
    right = (t * pow(y, c, P)) % P
    return left == right