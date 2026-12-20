#include <openssl/evp.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>

enum {
    KEY = 1,
    CHECKPOINT = 33,
    FRAME = 65,
    MAGIC = 79,
    ATTEMPT = 83,
    REQUESTED_CHECKPOINT = 84,
    SIGNATURE = 116,
    INPUT_SIZE = 180
};

static int verify_signature(const unsigned char *input)
{
    /* The terminating NUL is part of the signed message. */
    static const unsigned char domain[] = "IPvX/BOOTSTRAP-015/request";
    unsigned char message[sizeof domain + (SIGNATURE - FRAME)];
    memcpy(message, domain, sizeof domain);
    memcpy(message + sizeof domain, input + FRAME, SIGNATURE - FRAME);

    EVP_PKEY *key = EVP_PKEY_new_raw_public_key(EVP_PKEY_ED25519, NULL,
                                                input + KEY, 32);
    if (key == NULL)
        return 0;

    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    int valid = ctx != NULL &&
                EVP_DigestVerifyInit(ctx, NULL, NULL, NULL, key) == 1 &&
                EVP_DigestVerify(ctx, input + SIGNATURE, INPUT_SIZE - SIGNATURE,
                                 message, sizeof message) == 1;
    EVP_MD_CTX_free(ctx);
    EVP_PKEY_free(key);
    return valid;
}

static int verify_request(const unsigned char *input)
{
    static const unsigned char zero[32] = {0};
    unsigned char slot = input[0];
    const unsigned char header[] = {
        0x02, 0x01, 0x00, 0x00, 0x00, 0x05,
        0x02, 0x01, 0x00, 0x00, 0x00, slot,
        0x88, 0xb5
    };

    return (slot == 3 || slot == 4) &&
           memcmp(input + KEY, zero, 32) != 0 &&
           memcmp(input + CHECKPOINT, zero, 32) != 0 &&
           memcmp(input + FRAME, header, sizeof header) == 0 &&
           memcmp(input + MAGIC, "IXQ5", 4) == 0 &&
           input[ATTEMPT] >= 1 && input[ATTEMPT] <= 3 &&
           memcmp(input + REQUESTED_CHECKPOINT, input + CHECKPOINT, 32) == 0 &&
           verify_signature(input);
}

static int reject(void)
{
    fputs("REJECT\n", stderr);
    return 1;
}

int main(int argc, char **argv)
{
    unsigned char input[INPUT_SIZE + 1];
    (void)argv;
#ifdef SIGPIPE
    if (signal(SIGPIPE, SIG_IGN) == SIG_ERR)
        return reject();
#endif
    if (argc != 1 || fread(input, 1, sizeof input, stdin) != INPUT_SIZE ||
        ferror(stdin) || !feof(stdin) || !verify_request(input))
        return reject();

    if (putchar(input[ATTEMPT]) == EOF || fflush(stdout) == EOF)
        return reject();
    return 0;
}
