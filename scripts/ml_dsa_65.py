"""Signs with ML-DSA-65 (FIPS 204) for the scripts that write test vectors.

The signatures are the deterministic variant of the standard, whose random input is 32 zero
bytes, so the same key and message always give the same signature. Libraries usually offer only
the randomized variant, and vectors made with it could not be written again. The signer
reproduces the signature of the example in RFC 9964 appendix A.1 byte for byte. The algorithm
numbers in this file are those of FIPS 204.

THIS CODE IS FOR TESTS ONLY. It is slow and its timing depends on the private key, so it must
never be used to sign a real credential.
"""

import hashlib

Q = 8380417
N = 256
D = 13
K = 6
L = 5
ETA = 4
TAU = 49
BETA = TAU * ETA
GAMMA1 = 1 << 19
GAMMA2 = (Q - 1) // 32
OMEGA = 55
CHALLENGE_SIZE = 48

ROOT_OF_UNITY = 1753
ZETAS = [pow(ROOT_OF_UNITY, int("{:08b}".format(i)[::-1], 2), Q) for i in range(N)]

T1_BITS = 10
W1_BITS = 4
Z_BITS = 20


def shake256(data, size):
    """Returns the first bytes of the SHAKE256 output for some data."""
    return hashlib.shake_256(data).digest(size)


def ntt(polynomial):
    """Returns the number theoretic transform of a polynomial (algorithm 41)."""
    values = list(polynomial)
    m = 0
    length = N // 2

    while length >= 1:
        for start in range(0, N, 2 * length):
            m += 1

            for j in range(start, start + length):
                t = ZETAS[m] * values[j + length] % Q
                values[j + length] = (values[j] - t) % Q
                values[j] = (values[j] + t) % Q

        length //= 2

    return values


def inverse_ntt(polynomial):
    """Returns the polynomial that has the given transform (algorithm 42)."""
    values = list(polynomial)
    m = N
    length = 1

    while length < N:
        for start in range(0, N, 2 * length):
            m -= 1

            for j in range(start, start + length):
                t = values[j]
                values[j] = (t + values[j + length]) % Q
                values[j + length] = -ZETAS[m] * (t - values[j + length]) % Q

        length *= 2

    scale = pow(N, -1, Q)

    return [value * scale % Q for value in values]


def add(first, second):
    """Adds two polynomials."""
    return [(a + b) % Q for a, b in zip(first, second)]


def subtract(first, second):
    """Subtracts a polynomial from another."""
    return [(a - b) % Q for a, b in zip(first, second)]


def multiply(first, second):
    """Multiplies two polynomials given by their transforms."""
    return [a * b % Q for a, b in zip(first, second)]


def multiply_matrix(matrix, vector):
    """Multiplies a matrix by a vector, both given by transforms, and undoes the transform."""
    result = []

    for row in matrix:
        total = [0] * N

        for entry, polynomial in zip(row, vector):
            total = add(total, multiply(entry, polynomial))

        result.append(inverse_ntt(total))

    return result


def centered(value, modulus):
    """Returns the representative of a value that is closest to zero, the positive one of two."""
    remainder = value % modulus

    return remainder - modulus if remainder > modulus // 2 else remainder


def norm(vector):
    """Returns the largest absolute value among the coefficients of a vector."""
    return max(abs(centered(value, Q)) for polynomial in vector for value in polynomial)


def pack(values, bits):
    """Packs numbers of a fixed number of bits, the lowest bit first (algorithm 16)."""
    number = 0

    for position, value in enumerate(values):
        number |= value << (position * bits)

    return number.to_bytes(len(values) * bits // 8, "little")


def unpack(data, bits):
    """Returns the numbers of a fixed number of bits that some bytes hold (algorithm 18)."""
    number = int.from_bytes(data, "little")

    return [(number >> (i * bits)) & ((1 << bits) - 1) for i in range(len(data) * 8 // bits)]


def power_2_round(value):
    """Splits a value into its high part and its low 13 bits (algorithm 35)."""
    low = centered(value, 1 << D)

    return (value - low) >> D, low


def decompose(value):
    """Splits a value into its high and low parts around multiples of 2 * GAMMA2 (algorithm 36)."""
    low = centered(value, 2 * GAMMA2)

    if value - low == Q - 1:
        return 0, low - 1

    return (value - low) // (2 * GAMMA2), low


def expand_a(rho):
    """Derives the public matrix, given by its transform (algorithms 30 and 32)."""
    matrix = []

    for row in range(K):
        entries = []

        for column in range(L):
            stream = hashlib.shake_128(rho + bytes([column, row])).digest(3 * 4 * N)
            candidates = [value & 0x7FFFFF for value in unpack(stream, 24)]
            entries.append([value for value in candidates if value < Q][:N])

        matrix.append(entries)

    return matrix


def expand_s(rho_prime):
    """Derives the secret vectors s1 and s2 (algorithms 31 and 33)."""
    vectors = []

    for index in range(L + K):
        stream = shake256(rho_prime + index.to_bytes(2, "little"), 4 * N)
        vectors.append([(ETA - value) % Q for value in unpack(stream, 4) if value <= 2 * ETA][:N])

    return vectors[:L], vectors[L:]


def expand_mask(rho_second, counter):
    """Derives the mask vector of one signing attempt (algorithm 34)."""
    size = N * Z_BITS // 8

    return [
        [(GAMMA1 - value) % Q for value in unpack(shake256(rho_second + (counter + i).to_bytes(2, "little"), size), Z_BITS)]
        for i in range(L)
    ]


def sample_in_ball(challenge):
    """Derives the challenge polynomial, with 49 coefficients of 1 or -1 (algorithm 29)."""
    stream = shake256(challenge, 8 + 4 * N)
    signs = int.from_bytes(stream[:8], "little")
    position = 8
    polynomial = [0] * N

    for i in range(N - TAU, N):
        while stream[position] > i:
            position += 1

        j = stream[position]
        position += 1
        polynomial[i] = polynomial[j]
        polynomial[j] = Q - 1 if signs & 1 else 1
        signs >>= 1

    return polynomial


def pack_hint(hint):
    """Packs the positions of the hint bits (algorithm 20)."""
    positions = bytearray()
    ends = bytearray()

    for polynomial in hint:
        positions += bytes(i for i, bit in enumerate(polynomial) if bit)
        ends.append(len(positions))

    return bytes(positions).ljust(OMEGA, b"\x00") + bytes(ends)


def generate_key(seed):
    """Derives a key pair from a seed of 32 bytes (algorithm 6).

    Returns the encoded public key and the parts of the private key: the seed of the matrix, the
    signing seed, the hash of the public key, s1, s2 and the low part of t.
    """
    expanded = shake256(seed + bytes([K, L]), 128)
    rho = expanded[:32]
    s1, s2 = expand_s(expanded[32:96])
    products = multiply_matrix(expand_a(rho), [ntt(polynomial) for polynomial in s1])
    t = [add(product, polynomial) for product, polynomial in zip(products, s2)]
    split = [[power_2_round(value) for value in polynomial] for polynomial in t]
    public_key = rho + b"".join(pack([high for high, _ in polynomial], T1_BITS) for polynomial in split)
    t0 = [[low % Q for _, low in polynomial] for polynomial in split]

    return public_key, (rho, expanded[96:], shake256(public_key, 64), s1, s2, t0)


def sign(seed, message):
    """Returns the deterministic signature of a message with an empty context (algorithms 2 and 7)."""
    rho, signing_seed, key_hash, s1, s2, t0 = generate_key(seed)[1]
    matrix = expand_a(rho)
    s1_ntt = [ntt(polynomial) for polynomial in s1]
    s2_ntt = [ntt(polynomial) for polynomial in s2]
    t0_ntt = [ntt(polynomial) for polynomial in t0]
    message_hash = shake256(key_hash + b"\x00\x00" + message, 64)
    rho_second = shake256(signing_seed + b"\x00" * 32 + message_hash, 64)
    counter = 0

    while True:
        mask = expand_mask(rho_second, counter)
        counter += L
        w = multiply_matrix(matrix, [ntt(polynomial) for polynomial in mask])
        w1 = b"".join(pack([decompose(value)[0] for value in polynomial], W1_BITS) for polynomial in w)
        challenge = shake256(message_hash + w1, CHALLENGE_SIZE)
        c = ntt(sample_in_ball(challenge))
        z = [add(y, inverse_ntt(multiply(c, polynomial))) for y, polynomial in zip(mask, s1_ntt)]
        rest = [subtract(high, inverse_ntt(multiply(c, polynomial))) for high, polynomial in zip(w, s2_ntt)]
        low = [[decompose(value)[1] for value in polynomial] for polynomial in rest]

        if norm(z) >= GAMMA1 - BETA or norm(low) >= GAMMA2 - BETA:
            continue

        ct0 = [inverse_ntt(multiply(c, polynomial)) for polynomial in t0_ntt]
        hint = [
            [decompose(value)[0] != decompose((value + change) % Q)[0] for value, change in zip(polynomial, changes)]
            for polynomial, changes in zip(rest, ct0)
        ]

        if norm(ct0) >= GAMMA2 or sum(map(sum, hint)) > OMEGA:
            continue

        packed_z = b"".join(pack([(GAMMA1 - centered(value, Q)) for value in polynomial], Z_BITS) for polynomial in z)

        return challenge + packed_z + pack_hint(hint)
