/* Authenticate one IXN4 checkpoint notice against the supplied local pins. */
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include <openssl/evp.h>

#ifdef _WIN32
#include <fcntl.h>
#include <io.h>
#endif

enum {
    KEY_BYTES = 32,
    SIG_BYTES = 64,
    SIG_START = 500,
    NOTICE_MAX_BYTES = SIG_START + 4 * SIG_BYTES,
    OUTPUT_BYTES = 33
};

static uint64_t read_be64(const unsigned char *p)
{
    uint64_t n = 0;
    for (size_t i = 0; i < 8; ++i)
        n = (n << 8) | p[i];
    return n;
}

static int nonzero(const unsigned char *p, size_t len)
{
    for (size_t i = 0; i < len; ++i)
        if (p[i] != 0)
            return 1;
    return 0;
}

static int valid_pins(const unsigned char *pins)
{
    /* Witness keys and device pins share one distinctness requirement. */
    for (size_t i = 0; i < 8; ++i) {
        const unsigned char *pin = pins + i * KEY_BYTES;
        if (!nonzero(pin, KEY_BYTES))
            return 0;
        for (size_t j = 0; j < i; ++j)
            if (memcmp(pin, pins + j * KEY_BYTES, KEY_BYTES) == 0)
                return 0;
    }
    return 1;
}

static int verify(const unsigned char *key, const unsigned char *sig,
                  const unsigned char *message, size_t len)
{
    EVP_PKEY *pk = EVP_PKEY_new_raw_public_key(EVP_PKEY_ED25519, NULL,
                                               key, KEY_BYTES);
    if (!pk)
        return 0;
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    int ok = ctx && EVP_DigestVerifyInit(ctx, NULL, NULL, NULL, pk) == 1 &&
             EVP_DigestVerify(ctx, sig, SIG_BYTES, message, len) == 1;
    EVP_MD_CTX_free(ctx);
    EVP_PKEY_free(pk);
    return ok;
}

static int authenticate(const unsigned char *in, size_t len, unsigned char *out)
{
    if (len != SIG_START + 3 * SIG_BYTES && len != NOTICE_MAX_BYTES)
        return 0;

    unsigned char relay = in[312];
    const unsigned char ethernet[] = {
        0x02, 0x01, 0, 0, 0, relay, 0x02, 0x01, 0, 0, 0, 0x05, 0x88, 0xb5
    };
    if (memcmp(in, "IXP3", 4) || !nonzero(in + 4, 32) ||
        !nonzero(in + 36, 20) || !valid_pins(in + 56) ||
        (relay != 3 && relay != 4) ||
        memcmp(in + 313, ethernet, sizeof ethernet) ||
        memcmp(in + 327, "IXN4IXB1", 8))
        return 0;

    uint64_t height = read_be64(in + 367);
    uint64_t issued = read_be64(in + 375);
    if (height < 2 || height > 8 || issued < 2000000001 || issued > 2000000021 ||
        !nonzero(in + 383, 32) || !nonzero(in + 415, 32) ||
        memcmp(in + 447, in + 36, 20) || !nonzero(in + 467, 32))
        return 0;

    unsigned mask = in[499];
    if (mask != 0x07 && mask != 0x0b && mask != 0x0d &&
        mask != 0x0e && mask != 0x0f)
        return 0;
    if ((mask == 0x0f) != (len == NOTICE_MAX_BYTES))
        return 0;

    /* sizeof includes the required NUL after each domain tag. */
    static const unsigned char profile_tag[] = "IPvX/BOOTSTRAP-003/profile";
    unsigned char profile_input[sizeof profile_tag + 180];
    unsigned char profile[32];
    memcpy(profile_input, profile_tag, sizeof profile_tag);
    memcpy(profile_input + sizeof profile_tag, in + 4, 180);
    if (EVP_Digest(profile_input, sizeof profile_input, profile, NULL,
                   EVP_sha256(), NULL) != 1 || memcmp(profile, in + 335, 32))
        return 0;

    static const unsigned char message_tag[] = "IPvX/BOOTSTRAP-001";
    unsigned char message[sizeof message_tag + 168];
    memcpy(message, message_tag, sizeof message_tag);
    memcpy(message + sizeof message_tag, in + 331, 168);

    const unsigned char *sig = in + SIG_START;
    for (unsigned slot = 0; slot < 4; ++slot) {
        if (!(mask & (1u << slot)))
            continue;
        if (!verify(in + 56 + slot * KEY_BYTES, sig, message, sizeof message))
            return 0;
        sig += SIG_BYTES;
    }

    out[0] = (unsigned char)height;
    return EVP_Digest(message, sizeof message, out + 1, NULL,
                      EVP_sha256(), NULL) == 1;
}

int main(int argc, char **argv)
{
    unsigned char in[NOTICE_MAX_BYTES + 1], out[OUTPUT_BYTES];
    (void)argv;
#ifdef _WIN32
    if (_setmode(_fileno(stderr), _O_BINARY) == -1 ||
        _setmode(_fileno(stdin), _O_BINARY) == -1 ||
        _setmode(_fileno(stdout), _O_BINARY) == -1)
        goto reject;
#endif
    if (argc != 1)
        goto reject;
    size_t len = fread(in, 1, sizeof in, stdin);
    if (!feof(stdin) || ferror(stdin) || !authenticate(in, len, out))
        goto reject;
    if (fwrite(out, 1, sizeof out, stdout) == sizeof out && fflush(stdout) == 0)
        return 0;
reject:
    fputs("REJECT\n", stderr);
    return 1;
}
