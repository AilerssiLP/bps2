#include <stdio.h>
#include <openssl/bn.h>
#include <openssl/evp.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define BITS 512

void print_bignum(const char *label, BIGNUM *bn) {
    char *hex = BN_bn2hex(bn);
    printf("%s: %s\n", label, hex);
    OPENSSL_free(hex);
}

void generate_keys(BIGNUM *n, BIGNUM *e, BIGNUM *d) {
    BN_CTX *ctx = BN_CTX_new();
    BIGNUM *p = BN_new();
    BIGNUM *q = BN_new();
    BIGNUM *phi = BN_new();
    BIGNUM *gcd = BN_new();

    BN_generate_prime_ex(p, BITS / 2, 0, NULL, NULL, NULL);
    BN_generate_prime_ex(q, BITS / 2, 0, NULL, NULL, NULL);

    BN_mul(n, p, q, ctx);

    BIGNUM *p_1 = BN_new();
    BIGNUM *q_1 = BN_new();
    BN_sub(p_1, p, BN_value_one());
    BN_sub(q_1, q, BN_value_one());
    BN_mul(phi, p_1, q_1, ctx);

    BIGNUM *e_start = BN_new();
    BN_set_word(e_start, 65537);  
    BN_copy(e, e_start);

    BN_gcd(gcd, phi, e, ctx);
    while (!BN_is_one(gcd)) {
        BN_add(e, e, BN_value_one());
        BN_gcd(gcd, phi, e, ctx);
    }

    BN_mod_inverse(d, e, phi, ctx);

    BN_free(p);
    BN_free(q);
    BN_free(phi);
    BN_free(gcd);
    BN_free(p_1);
    BN_free(q_1);
    BN_free(e_start);
    BN_CTX_free(ctx);
}

void sign_file(const char *filename, BIGNUM *n, BIGNUM *d, BIGNUM *signature) {
    unsigned char hash[EVP_MAX_MD_SIZE];
    FILE *file = fopen(filename, "rb");
    if (!file) {
        fprintf(stderr, "Nepodarilo sa otvoriť súbor %s\n", filename);
        exit(EXIT_FAILURE);
    }
    EVP_MD_CTX *md5_ctx = EVP_MD_CTX_new();
    EVP_DigestInit(md5_ctx, EVP_md5());
    unsigned char buffer[1024];
    size_t bytesRead;
    while ((bytesRead = fread(buffer, 1, sizeof(buffer), file)) > 0) {
        EVP_DigestUpdate(md5_ctx, buffer, bytesRead);
    }
    EVP_DigestFinal(md5_ctx, hash, NULL);
    fclose(file);
    EVP_MD_CTX_free(md5_ctx);

    BIGNUM *hash_bn = BN_new();
    BN_bin2bn(hash, EVP_MD_size(EVP_md5()), hash_bn);

    BN_CTX *ctx = BN_CTX_new();

    BN_mod_exp(signature, hash_bn, d, n, ctx);

    BN_free(hash_bn);
    BN_CTX_free(ctx);
}

int verify_signature(const char *filename, BIGNUM *n, BIGNUM *e, BIGNUM *signature) {
    unsigned char hash[EVP_MAX_MD_SIZE];
    FILE *file = fopen(filename, "rb");
    if (!file) {
        fprintf(stderr, "Nepodarilo sa otvoriť súbor %s\n", filename);
        exit(EXIT_FAILURE);
    }
    EVP_MD_CTX *md5_ctx = EVP_MD_CTX_new();
    EVP_DigestInit(md5_ctx, EVP_md5());
    unsigned char buffer[1024];
    size_t bytesRead;
    while ((bytesRead = fread(buffer, 1, sizeof(buffer), file)) > 0) {
        EVP_DigestUpdate(md5_ctx, buffer, bytesRead);
    }
    EVP_DigestFinal(md5_ctx, hash, NULL);
    fclose(file);
    EVP_MD_CTX_free(md5_ctx);

    BIGNUM *hash_bn = BN_new();
    BN_bin2bn(hash, EVP_MD_size(EVP_md5()), hash_bn);

    BIGNUM *computed_hash = BN_new();
    BN_CTX *ctx = BN_CTX_new();

    BN_mod_exp(computed_hash, signature, e, n, ctx);

    int result = BN_cmp(hash_bn, computed_hash);

    BN_free(hash_bn);
    BN_free(computed_hash);
    BN_CTX_free(ctx);

    return (result == 0) ? 1 : 0;
}

void save_signature(const char *signatureFilename, BIGNUM *signature) {
    FILE *signatureFile = fopen(signatureFilename, "wb");
    if (!signatureFile) {
        fprintf(stderr, "Nepodarilo sa otvoriť súbor %s na uloženie podpisu.\n", signatureFilename);
        exit(EXIT_FAILURE);
    }

    size_t signatureLength = BN_num_bytes(signature);

    unsigned char *signatureBytes = (unsigned char *)malloc(signatureLength);
    if (!signatureBytes) {
        fprintf(stderr, "Chyba pri alokácii pamäte pre podpis.\n");
        fclose(signatureFile);
        exit(EXIT_FAILURE);
    }

    BN_bn2bin(signature, signatureBytes);

    fwrite(signatureBytes, 1, signatureLength, signatureFile);

    fclose(signatureFile);
    free(signatureBytes);
}

int is_regular_file(const char *path) {
    struct stat path_stat;
    stat(path, &path_stat);
    return S_ISREG(path_stat.st_mode);
}

void load_signature(const char *signatureFilename, BIGNUM *signature) {
    FILE *signatureFile = fopen(signatureFilename, "rb");
    if (!signatureFile) {
        fprintf(stderr, "Nepodarilo sa otvoriť súbor %s na načítanie podpisu.\n", signatureFilename);
        exit(EXIT_FAILURE);
    }

    fseek(signatureFile, 0, SEEK_END);
    size_t signatureLength = ftell(signatureFile);
    fseek(signatureFile, 0, SEEK_SET);

    unsigned char *signatureBytes = (unsigned char *)malloc(signatureLength);
    if (!signatureBytes) {
        fprintf(stderr, "Chyba pri alokácii pamäte pre podpis.\n");
        fclose(signatureFile);
        exit(EXIT_FAILURE);
    }

    fread(signatureBytes, 1, signatureLength, signatureFile);
    BN_bin2bn(signatureBytes, signatureLength, signature);

    fclose(signatureFile);
    free(signatureBytes);
}

void save_key(const char *filename, BIGNUM *n, BIGNUM *e, BIGNUM *d) {
    FILE *keyFile = fopen(filename, "wb");
    if (!keyFile) {
        fprintf(stderr, "Nepodarilo sa otvoriť súbor %s na uloženie kľúča.\n", filename);
        exit(EXIT_FAILURE);
    }

    size_t n_size = BN_num_bytes(n);
    fwrite(&n_size, sizeof(n_size), 1, keyFile);
    unsigned char *n_bytes = new unsigned char[n_size];
    BN_bn2bin(n, n_bytes);
    fwrite(n_bytes, 1, n_size, keyFile);
    free(n_bytes);
    
    size_t e_size = BN_num_bytes(e);
    fwrite(&e_size, sizeof(e_size), 1, keyFile);
    unsigned char *e_bytes = new unsigned char[e_size];
    BN_bn2bin(e, e_bytes);
    fwrite(e_bytes, 1, e_size, keyFile);
    free(e_bytes);
    
    size_t d_size = BN_num_bytes(d);
    fwrite(&d_size, sizeof(d_size), 1, keyFile);
    unsigned char *d_bytes = new unsigned char[d_size];
    BN_bn2bin(d, d_bytes);
    fwrite(d_bytes, 1, d_size, keyFile);
    free(d_bytes);
    
    fclose(keyFile);
}

void load_key(const char *filename, BIGNUM *n, BIGNUM *e, BIGNUM *d) {
    FILE *keyFile = fopen(filename, "rb");
    if (!keyFile) {
        fprintf(stderr, "Nepodarilo sa otvoriť súbor %s na načítanie kľúča.\n", filename);
        exit(EXIT_FAILURE);
    }

    size_t n_size;
    fread(&n_size, sizeof(n_size), 1, keyFile);
    unsigned char *n_bytes = new unsigned char[n_size];
    fread(n_bytes, 1, n_size, keyFile);
    BN_bin2bn(n_bytes, n_size, n);
    free(n_bytes);
    
    size_t e_size;
    fread(&e_size, sizeof(e_size), 1, keyFile);
    unsigned char *e_bytes = new unsigned char[e_size];
    fread(e_bytes, 1, e_size, keyFile);
    BN_bin2bn(e_bytes, e_size, e);
    free(e_bytes);

    size_t d_size;
    fread(&d_size, sizeof(d_size), 1, keyFile);
    unsigned char *d_bytes = new unsigned char[d_size];
    fread(d_bytes, 1, d_size, keyFile);
    BN_bin2bn(d_bytes, d_size, d);
    free(d_bytes);
    
    fclose(keyFile);
}

int main(int argc, char *argv[]) {
    if (argc != 4) {
        fprintf(stderr, "Použitie: %s <podpis/overenie> <cesta_k_suboru> <cesta_k_klucovemu_suboru>\n", argv[0]);
        return EXIT_FAILURE;
    }

    const char *mode = argv[1];
    const char *filePath = argv[2];
    const char *keyFilePath = argv[3];

    if (!is_regular_file(filePath)) {
        fprintf(stderr, "%s nie je obyčajný súbor.\n", filePath);
        return EXIT_FAILURE;
    }

    BIGNUM *n = BN_new();
    BIGNUM *e = BN_new();
    BIGNUM *d = BN_new();

    if (access(keyFilePath, F_OK) != -1) {
        load_key(keyFilePath, n, e, d);
    } else {
        generate_keys(n, e, d);
        save_key(keyFilePath, n, e, d);
    }

    if (strcmp(mode, "podpis") == 0) {
        BIGNUM *signature = BN_new();
        sign_file(filePath, n, d, signature);
        printf("Súbor bol podpísaný: %s\n", filePath);

        char signatureFilename[1024];
        snprintf(signatureFilename, sizeof(signatureFilename), "%s.sig", filePath);
        save_signature(signatureFilename, signature);
        printf("Podpis bol úspešne uložený do súboru %s.\n", signatureFilename);
        print_bignum("Modulus (n)", n);
        print_bignum("Verejný exponent (e)", e);
        print_bignum("Súkromný exponent (d)", d);
        BN_free(signature);
    } else if (strcmp(mode, "overenie") == 0) {
        BIGNUM *signature = BN_new();
        char signatureFilename[1024];
        snprintf(signatureFilename, sizeof(signatureFilename), "%s.sig", filePath);

        load_signature(signatureFilename, signature);
        if (verify_signature(filePath, n, e, signature)) {
            printf("Overenie pre súbor %s bolo úspešné.\n", filePath);
        } else {
            printf("Overenie pre súbor %s zlyhalo.\n", filePath);
        }
        BN_free(signature);
    } else {
        fprintf(stderr, "Neplatný režim. Použite 'podpis' alebo 'overenie'.\n");
    }

    BN_free(n);
    BN_free(e);
    BN_free(d);

    return EXIT_SUCCESS;
}
