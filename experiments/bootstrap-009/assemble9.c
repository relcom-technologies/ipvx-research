/* BOOTSTRAP-009. No state persists across invocations. */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <openssl/evp.h>

typedef unsigned char byte;
enum {
    LOCAL = 312, REGISTRY = 36, WITNESSES = 56, PINS = 184,
    QUESTION = 83, REPLY = 211, ENROLL = 4 * (QUESTION + REPLY),
    INPUT_LIMIT = LOCAL + ENROLL + 2 * (1 + 4 * 65),
    BODY = 168, MAX_CERT = BODY + 1 + 4 * 64, PROOF = 150,
    UPDATE = 14 + 8 + 256 + 2 * PROOF,
    MAX_CAPTURE = 24 + 15 * 16 + ENROLL + 7 * (UPDATE + MAX_CERT)
};

struct deployment {
    const byte *local;
    byte profile[32], predecessor[32], pairs[256], root[32], proof[2][PROOF];
};

struct certificate {
    byte data[MAX_CERT];
    size_t len;
};

struct writer {
    byte *data;
    size_t cap, len;
};

#define WRITER(array) { (array), sizeof(array), 0 }

static void reject(void)
{
    fputs("REJECT\n", stderr);
    exit(1);
}

static void put(struct writer *w, const void *p, size_t n)
{
    if (n > w->cap - w->len)
        reject();
    memcpy(w->data + w->len, p, n);
    w->len += n;
}

static void octet(struct writer *w, byte v)
{
    put(w, &v, 1);
}

static void be64(struct writer *w, uint64_t v)
{
    for (int i = 7; i >= 0; --i)
        octet(w, (byte)(v >> (8 * i)));
}

static void le32(struct writer *w, uint32_t v)
{
    for (int i = 0; i < 4; ++i)
        octet(w, (byte)(v >> (8 * i)));
}

static void hash(byte out[32], const void *p, size_t n)
{
    size_t length = 0;
    if (EVP_Q_digest(NULL, "SHA256", NULL, p, n, out, &length) != 1 || length != 32)
        reject();
}

static void verify(const byte *key, const byte *sig, const struct writer *message)
{
    EVP_PKEY *pk = EVP_PKEY_new_raw_public_key_ex(NULL, "ED25519", NULL, key, 32);
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    int valid = pk && ctx &&
        EVP_DigestVerifyInit(ctx, NULL, NULL, NULL, pk) == 1 &&
        EVP_DigestVerify(ctx, sig, 64, message->data, message->len) == 1;
    EVP_MD_CTX_free(ctx);
    EVP_PKEY_free(pk);
    if (!valid)
        reject();
}

static void nonzero(const byte *p, size_t n)
{
    for (size_t i = 0; i < n; ++i)
        if (p[i] != 0)
            return;
    reject();
}

static void distinct(const byte *const entries[], size_t count)
{
    for (size_t i = 0; i < count; ++i) {
        nonzero(entries[i], 32);
        for (size_t j = 0; j < i; ++j)
            if (memcmp(entries[i], entries[j], 32) == 0)
                reject();
    }
}

static void ethernet(byte header[14], byte dst, byte src)
{
    const byte h[14] = {2,1,0,0,0,dst, 2,1,0,0,0,src, 0x88,0xb5};
    memcpy(header, h, sizeof h);
}

static void check_pins(struct deployment *d)
{
    const byte *local = d->local;
    const byte *entries[8];
    if (memcmp(local, "IXP3", 4) != 0)
        reject();
    nonzero(local + 4, 32);
    nonzero(local + REGISTRY, 20);
    for (int i = 0; i < 8; ++i)
        entries[i] = local + WITNESSES + i * 32;
    distinct(entries, 8);

    /* Each of these domain strings includes exactly one trailing zero. */
    static const char profile[] = "IPvX/BOOTSTRAP-003/profile";
    static const char start[] = "IPvX/BOOTSTRAP-003/start";
    byte buf[256];
    struct writer w = WRITER(buf);
    put(&w, profile, sizeof profile);
    put(&w, local + 4, PINS - 4);
    hash(d->profile, buf, w.len);
    w.len = 0;
    put(&w, start, sizeof start);
    put(&w, d->profile, 32);
    put(&w, local + PINS, 128);
    hash(d->predecessor, buf, w.len);
}

static void check_enrollment(struct deployment *d)
{
    static const char domain[] = "IPvX/BOOTSTRAP-002/enroll";
    const byte *keys[12], *challenges[4];
    for (int i = 0; i < 4; ++i) {
        byte slot = (byte)(i + 1);
        const byte *frame = d->local + LOCAL + i * (QUESTION + REPLY);
        const byte *q = frame + 14, *r = q + QUESTION;
        byte header[14], pin[32], buf[sizeof domain + 133];
        struct writer message = WRITER(buf);

        ethernet(header, slot, 5);
        if (memcmp(frame, header, 14) || memcmp(q, "IXQ2", 4) ||
            q[4] != slot || memcmp(q + 5, d->profile, 32))
            reject();
        ethernet(header, 5, slot);
        if (memcmp(frame + QUESTION, header, 14) || memcmp(r, "IXE2", 4) ||
            memcmp(r + 4, q + 4, 65))
            reject();

        challenges[i] = q + 37;
        keys[i] = d->local + WITNESSES + 32 * i;
        keys[4 + 2 * i] = r + 69;
        keys[5 + 2 * i] = r + 101;
        hash(pin, r + 69, 64);
        if (memcmp(pin, d->local + PINS + 32 * i, 32))
            reject();
        put(&message, domain, sizeof domain);
        put(&message, r, 133);
        verify(r + 69, r + 133, &message);
        memcpy(d->pairs + 64 * i, r + 69, 64);
    }
    distinct(challenges, 4);
    distinct(keys, 12);
}

static void registry_state(byte out[32], const byte pairs[256], int selector)
{
    static const char prefix[] =
        "{\"allowed\":[[1,3,2],[1,4,2],[2,3,1],[2,4,1]],"
        "\"links\":[[1,3,1],[3,2,1],[2,4,2],[4,1,2]],\"registrations\":[";
    static const char suffix[] = "],\"schema\":\"STACK-001\",\"withdrawn\":";
    static const char *const withdrawn[] = {"null}", "[1,2]}", "[2,1]}"};
    static const char hex[] = "0123456789abcdef";
    byte buf[768];
    struct writer w = WRITER(buf);
    put(&w, prefix, sizeof prefix - 1);
    for (int i = 0; i < 4; ++i) {
        if (i)
            octet(&w, ',');
        octet(&w, '[');
        for (int j = 0; j < 2; ++j) {
            if (j)
                octet(&w, ',');
            octet(&w, '"');
            for (int k = 0; k < 32; ++k) {
                byte v = pairs[64 * i + 32 * j + k];
                octet(&w, hex[v >> 4]);
                octet(&w, hex[v & 15]);
            }
            octet(&w, '"');
        }
        octet(&w, ']');
    }
    put(&w, suffix, sizeof suffix - 1);
    put(&w, withdrawn[selector], strlen(withdrawn[selector]));
    hash(out, buf, w.len);
}

static void make_leaf(struct deployment *d, int index, byte key[32], byte leaf[32])
{
    static const char owner_label[] = "STACK-001/test owner";
    static const char key_label[] = "IPvX/NAME-001/key";
    byte node[32] = {0}, owner[32], buf[128];
    struct writer w = WRITER(buf);
    struct writer record = { d->proof[index] + 34, 84, 0 };
    node[31] = (byte)(index + 1);
    put(&w, owner_label, sizeof owner_label - 1);
    put(&w, node, 32);
    hash(owner, buf, w.len);

    be64(&record, 1);
    be64(&record, 2000000000);
    be64(&record, 2000000300);
    put(&record, node, 32);
    put(&record, owner, 20);
    be64(&record, 1);

    w.len = 0;
    put(&w, key_label, sizeof key_label);
    put(&w, d->profile, 32);
    put(&w, d->local + REGISTRY, 20);
    put(&w, index == 0 ? "one.lab" : "two.lab", 7);
    hash(key, buf, w.len);
    w.len = 0;
    octet(&w, 0);
    put(&w, key, 32);
    put(&w, record.data, record.len);
    hash(leaf, buf, w.len);
}

static int bit(const byte key[32], int i)
{
    return (key[31 - i / 8] >> (i % 8)) & 1;
}

static void parent(byte out[32], const byte left[32], const byte right[32])
{
    byte buf[65] = {1};
    memcpy(buf + 1, left, 32);
    memcpy(buf + 33, right, 32);
    hash(out, buf, sizeof buf);
}

static void ascend(byte current[32], const byte sibling[32], int right)
{
    if (right)
        parent(current, sibling, current);
    else
        parent(current, current, sibling);
}

static void name_tree(struct deployment *d)
{
    byte keys[2][32], branch[2][32], empty[32], tag = 2;
    make_leaf(d, 0, keys[0], branch[0]);
    make_leaf(d, 1, keys[1], branch[1]);
    int split = 255;
    while (split >= 0 && bit(keys[0], split) == bit(keys[1], split))
        --split;
    if (split < 0)
        reject();
    hash(empty, &tag, 1);
    for (int i = 0; i < 256; ++i) {
        if (i == split) {
            /* Save both siblings before replacing branch 0 by the common parent. */
            for (int j = 0; j < 2; ++j) {
                byte *proof = d->proof[j];
                proof[0] = proof[1] = 1;
                memset(proof + 2, 0, 32);
                proof[2 + 31 - i / 8] = (byte)(1u << (i % 8));
                memcpy(proof + 118, branch[1 - j], 32);
            }
            ascend(branch[0], branch[1], bit(keys[0], i));
        } else {
            ascend(branch[0], empty, bit(keys[0], i));
            if (i < split)
                ascend(branch[1], empty, bit(keys[1], i));
        }
        parent(empty, empty, empty);
    }
    memcpy(d->root, branch[0], 32);
}

static const byte *certify(struct deployment *d, struct certificate *cert,
                           int height, int source, const byte *votes, const byte *end)
{
    static const char domain[] = "IPvX/BOOTSTRAP-001";
    byte buf[sizeof domain + BODY], state[32], mask = 0;
    const byte *signatures[4] = {NULL};
    struct writer message = WRITER(buf), result = WRITER(cert->data);
    if (votes == end)
        reject();
    int count = *votes++;
    if ((count != 3 && count != 4) || end - votes < 65 * count)
        reject();

    registry_state(state, d->pairs, height == 1 ? 0 : source);
    put(&message, domain, sizeof domain);
    put(&message, "IXB1", 4);
    put(&message, d->profile, 32);
    be64(&message, height);
    be64(&message, height == 1 ? 2000000000 : 2000000004);
    put(&message, d->predecessor, 32);
    put(&message, state, 32);
    put(&message, d->local + REGISTRY, 20);
    put(&message, d->root, 32);
    if (message.len != sizeof buf)
        reject();

    for (int i = 0; i < count; ++i) {
        int idx = *votes++ - 1;
        if (idx < 0 || idx >= 4 || signatures[idx])
            reject();
        verify(d->local + WITNESSES + 32 * idx, votes, &message);
        signatures[idx] = votes;
        mask |= (byte)(1u << idx);
        votes += 64;
    }
    hash(d->predecessor, buf, message.len);
    put(&result, buf + sizeof domain, BODY);
    octet(&result, mask);
    for (int i = 0; i < 4; ++i)
        if (signatures[i])
            put(&result, signatures[i], 64);
    cert->len = result.len;
    return votes;
}

static void record_header(struct writer *out, int index, uint32_t len)
{
    le32(out, index < 12 ? 2000000000 : 2000000004);
    le32(out, index);
    le32(out, len);
    le32(out, len);
}

static void capture(struct writer *out, const struct deployment *d,
                    const struct certificate certs[2], int source)
{
    static const byte header[24] = {
        0xd4, 0xc3, 0xb2, 0xa1, 2, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0xff, 0xff, 0, 0, 1, 0, 0, 0
    };
    const byte *frame = d->local + LOCAL;
    const byte slots[7] = {1, 2, 3, 4, 4, (byte)(3 - source), (byte)source};
    put(out, header, sizeof header);
    for (int i = 0; i < 8; ++i) {
        int length = i % 2 == 0 ? QUESTION : REPLY;
        record_header(out, i, length);
        put(out, frame, length);
        frame += length;
    }
    for (int i = 0; i < 7; ++i) {
        byte h[14];
        const struct certificate *cert = &certs[i >= 4];
        record_header(out, i + 8, (uint32_t)(UPDATE + cert->len));
        ethernet(h, slots[i], 5);
        put(out, h, 14);
        put(out, "IXU2", 4);
        octet(out, slots[i]);
        octet(out, i < 4 ? 0 : (byte)source);
        octet(out, (byte)(cert->len >> 8));
        octet(out, (byte)cert->len);
        put(out, cert->data, cert->len);
        put(out, d->pairs, sizeof d->pairs);
        put(out, d->proof, sizeof d->proof);
    }
}

int main(int argc, char **argv)
{
    byte input[INPUT_LIMIT + 1], output[MAX_CAPTURE];
    struct writer out = WRITER(output);
    struct deployment d = {0};
    struct certificate certs[2];
    if (argc != 2 || (strcmp(argv[1], "1") && strcmp(argv[1], "2")))
        reject();
    int source = argv[1][0] - '0';
    size_t n = fread(input, 1, sizeof input, stdin);
    if (ferror(stdin) || !feof(stdin) || n < LOCAL + ENROLL + 2 * (1 + 3 * 65) ||
        n > INPUT_LIMIT)
        reject();

    d.local = input;
    check_pins(&d);
    check_enrollment(&d);
    name_tree(&d);
    const byte *p = input + LOCAL + ENROLL;
    for (int i = 0; i < 2; ++i)
        p = certify(&d, &certs[i], i + 1, source, p, input + n);
    if (p != input + n)
        reject();
    capture(&out, &d, certs, source);
    if (fwrite(output, 1, out.len, stdout) != out.len || fflush(stdout) == EOF)
        reject();
    return 0;
}
