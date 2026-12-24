/* BOOTSTRAP-016. The caller supplies the profile, relay, new pin and trusted H3. */
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include <openssl/evp.h>

#ifdef _WIN32
#include <fcntl.h>
#include <io.h>
#endif

typedef unsigned char byte;

enum {
    KEY = 32, PAIR = 64, FRAME = 939, DEVICES = 383,
    INSTALLED = 345, CANDIDATE = INSTALLED + FRAME, INPUT = CANDIDATE + FRAME
};

static int nonzero(const byte *p, size_t len)
{
    for (size_t i = 0; i < len; ++i)
        if (p[i] != 0)
            return 1;
    return 0;
}

static int distinct_nonzero(const byte *const values[], size_t count)
{
    for (size_t i = 0; i < count; ++i) {
        if (!nonzero(values[i], KEY))
            return 0;
        for (size_t j = 0; j < i; ++j)
            if (memcmp(values[i], values[j], KEY) == 0)
                return 0;
    }
    return 1;
}

static uint64_t read_u64(const byte *p)
{
    uint64_t value = 0;
    for (int i = 0; i < 8; ++i)
        value = (value << 8) | p[i];
    return value;
}

static int hash(const void *p, size_t len, byte out[32])
{
    unsigned int n;
    return EVP_Digest(p, len, out, &n, EVP_sha256(), NULL) == 1 && n == 32;
}

static int hash_matches(const void *p, size_t len, const byte *expected)
{
    byte digest[32];
    return hash(p, len, digest) && memcmp(digest, expected, 32) == 0;
}

static int signed_by(const byte *key, const byte *sig, const byte *msg, size_t len)
{
    EVP_PKEY *pk = EVP_PKEY_new_raw_public_key(EVP_PKEY_ED25519, NULL, key, KEY);
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    int ok = pk && ctx && EVP_DigestVerifyInit(ctx, NULL, NULL, NULL, pk) == 1 &&
             EVP_DigestVerify(ctx, sig, 64, msg, len) == 1;
    EVP_MD_CTX_free(ctx);
    EVP_PKEY_free(pk);
    return ok;
}

static int check_registry(const byte *f, int relay, int height)
{
    static const char digits[] = "0123456789abcdef";
    char keys[8][65], line[1024];
    for (int i = 0; i < 8; ++i) {
        const byte *key = f + DEVICES + i * KEY;
        for (int j = 0; j < KEY; ++j) {
            keys[i][2 * j] = digits[key[j] >> 4];
            keys[i][2 * j + 1] = digits[key[j] & 15];
        }
        keys[i][64] = '\0';
    }

    const char *epochs = relay == 3 ? "\"epochs\":[1,1,2,1]," : "\"epochs\":[1,1,1,2],";
    int n = snprintf(line, sizeof line,
        "{\"allowed\":[[1,3,2],[1,4,2],[2,3,1],[2,4,1]],%s"
        "\"links\":[[1,3,1],[3,2,1],[2,4,2],[4,1,2]],"
        "\"registrations\":[[\"%s\",\"%s\"],[\"%s\",\"%s\"],[\"%s\",\"%s\"],[\"%s\",\"%s\"]],"
        "\"schema\":\"%s\",\"withdrawn\":%s}",
        height == 3 ? "" : epochs,
        keys[0], keys[1], keys[2], keys[3], keys[4], keys[5], keys[6], keys[7],
        height == 3 ? "STACK-001" : "BOOTSTRAP-016", relay == 3 ? "[1,2]" : "[2,1]");
    return n > 0 && (size_t)n < sizeof line && hash_matches(line, (size_t)n, f + 106);
}

static int check_frame(const byte *input, const byte *profile, const byte *f,
                       int height, byte identity[32])
{
    static const byte tag[] = "IPvX/BOOTSTRAP-001";
    const byte r = input[312];
    const byte envelope[] = {
        2, 1, 0, 0, 0, r, 2, 1, 0, 0, 0, 5, 0x88, 0xb5,
        'I', 'X', 'U', '2', r, (byte)(r - 2), 1, 0x69, 'I', 'X', 'B', '1'
    };
    if (memcmp(f, envelope, sizeof envelope) || memcmp(f + 26, profile, 32) ||
        read_u64(f + 58) != (uint64_t)height ||
        read_u64(f + 66) != (height == 3 ? 2000000004u : 2000000005u) ||
        !nonzero(f + 74, 32) || !nonzero(f + 106, 32) ||
        memcmp(f + 138, input + 36, 20) || !nonzero(f + 158, 32) ||
        f[190] != (height == 3 ? 0x0d : 0x0b) || !check_registry(f, r, height))
        return 0;

    /* sizeof tag includes the zero octet before the signed certificate fields. */
    byte message[sizeof tag + 168];
    memcpy(message, tag, sizeof tag);
    memcpy(message + sizeof tag, f + 22, 168);
    const int slots[] = {1, height == 3 ? 3 : 2, 4};
    for (int i = 0; i < 3; ++i) {
        const byte *witness = input + 56 + KEY * (slots[i] - 1);
        if (!signed_by(witness, f + 191 + 64 * i, message, sizeof message))
            return 0;
    }
    return hash(message, sizeof message, identity);
}

static int check_devices(const byte *input, const byte *old, const byte *next)
{
    const byte *keys[14];
    for (int i = 0; i < 4; ++i) {
        keys[i] = input + 56 + i * KEY;
        keys[4 + 2 * i] = old + PAIR * i;
        keys[5 + 2 * i] = old + PAIR * i + KEY;
        if (!hash_matches(old + PAIR * i, PAIR, input + 184 + KEY * i))
            return 0;
        if (i + 1 != input[312] && memcmp(old + PAIR * i, next + PAIR * i, PAIR))
            return 0;
    }
    keys[12] = next + PAIR * (input[312] - 1);
    keys[13] = keys[12] + KEY;
    return distinct_nonzero(keys, 14) && hash_matches(keys[12], PAIR, input + 313);
}

static int verify(const byte *input, byte identity[32])
{
    static const byte tag[] = "IPvX/BOOTSTRAP-003/profile";
    const byte *local[8], *h3 = input + INSTALLED, *h4 = input + CANDIDATE;
    byte material[sizeof tag + 180], profile[32], previous[32];
    for (int i = 0; i < 8; ++i)
        local[i] = input + 56 + KEY * i;
    if (memcmp(input, "IXP3", 4) || !nonzero(input + 4, 32) ||
        !nonzero(input + 36, 20) || !distinct_nonzero(local, 8) ||
        (input[312] != 3 && input[312] != 4) || !nonzero(input + 313, 32))
        return 0;

    memcpy(material, tag, sizeof tag);
    memcpy(material + sizeof tag, input + 4, 180);
    return hash(material, sizeof material, profile) &&
           check_devices(input, h3 + DEVICES, h4 + DEVICES) &&
           memcmp(h3 + 158, h4 + 158, 32) == 0 &&
           memcmp(h3 + 639, h4 + 639, 300) == 0 &&
           check_frame(input, profile, h3, 3, previous) &&
           memcmp(previous, h4 + 74, 32) == 0 &&
           check_frame(input, profile, h4, 4, identity);
}

int main(int argc, char **argv)
{
    byte input[INPUT], output[33] = {2};
    (void)argv;
#ifdef _WIN32
    if (_setmode(_fileno(stdin), _O_BINARY) == -1 ||
        _setmode(_fileno(stdout), _O_BINARY) == -1 ||
        _setmode(_fileno(stderr), _O_BINARY) == -1)
        return 1;
#endif
    if (argc != 1 || fread(input, 1, sizeof input, stdin) != sizeof input ||
        fgetc(stdin) != EOF || ferror(stdin) || !verify(input, output + 1)) {
        fputs("REJECT\n", stderr);
        return 1;
    }
    return fwrite(output, 1, sizeof output, stdout) == sizeof output && !fflush(stdout) ? 0 : 1;
}
