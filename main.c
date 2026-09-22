#include <openssl/evp.h>
#include <openssl/rand.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define BLOCK_SIZE 16
#define DICT_SIZE 256
#define BUF_SIZE 4096
#define PATH_SIZE 4096

struct table_entry {
	uint8_t block[BLOCK_SIZE];
	uint8_t value;
};

static int make_path(char path[PATH_SIZE], const char *name, const char *suffix)
{
	int len = snprintf(path, PATH_SIZE, "%s%s", name, suffix);

	if (len < 0 || len >= PATH_SIZE) {
		fprintf(stderr, "path is too long\n");
		return -1;
	}

	return 0;
}

static FILE *open_file(const char *path, const char *mode)
{
	FILE *file = fopen(path, mode);

	if (!file)
		perror(path);

	return file;
}

static int write_dictionary(FILE *file)
{
	uint8_t block[BLOCK_SIZE] = {0};
	int i;

	for (i = 0; i < DICT_SIZE; i++) {
		block[0] = (uint8_t)i;
		if (fwrite(block, 1, sizeof(block), file) != sizeof(block))
			return -1;
	}

	return 0;
}

static int prepare(const char *name, int mode)
{
	char expanded_path[PATH_SIZE];
	char dict_path[PATH_SIZE];
	uint8_t block[BLOCK_SIZE] = {0};
	FILE *input;
	FILE *expanded;
	FILE *dict;
	long blocks = 0;
	int c;

	if (make_path(expanded_path, name, ".expanded") < 0)
		return -1;

	input = open_file(name, "rb");
	if (!input)
		return -1;

	expanded = open_file(expanded_path, "wb");
	if (!expanded) {
		fclose(input);
		return -1;
	}

	if (mode == 2 && write_dictionary(expanded) < 0) {
		fprintf(stderr, "cannot write dictionary\n");
		fclose(input);
		fclose(expanded);
		return -1;
	}

	while ((c = fgetc(input)) != EOF) {
		block[0] = (uint8_t)c;
		if (fwrite(block, 1, sizeof(block), expanded) != sizeof(block)) {
			fprintf(stderr, "cannot write %s\n", expanded_path);
			fclose(input);
			fclose(expanded);
			return -1;
		}
		blocks++;
	}

	if (ferror(input)) {
		fprintf(stderr, "cannot read %s\n", name);
		fclose(input);
		fclose(expanded);
		return -1;
	}

	fclose(input);
	fclose(expanded);

	if (mode == 1) {
		if (make_path(dict_path, name, ".dict") < 0)
			return -1;

		dict = open_file(dict_path, "wb");
		if (!dict)
			return -1;
		if (write_dictionary(dict) < 0) {
			fprintf(stderr, "cannot write %s\n", dict_path);
			fclose(dict);
			return -1;
		}
		fclose(dict);

		printf("expanded data: %s (%ld blocks)\n", expanded_path, blocks);
		printf("dictionary: %s\n", dict_path);
	} else {
		printf("dictionary + expanded data: %s (256 + %ld blocks)\n",
			expanded_path, blocks);
	}

	return 0;
}

static int encrypt_file(const char *input_path, const char *output_path,
		const uint8_t key[BLOCK_SIZE])
{
	uint8_t input_buf[BUF_SIZE];
	uint8_t output_buf[BUF_SIZE + BLOCK_SIZE];
	EVP_CIPHER_CTX *ctx;
	FILE *input;
	FILE *output;
	size_t n;
	int output_len;
	int status = -1;

	input = open_file(input_path, "rb");
	if (!input)
		return -1;

	output = open_file(output_path, "wb");
	if (!output) {
		fclose(input);
		return -1;
	}

	ctx = EVP_CIPHER_CTX_new();
	if (!ctx)
		goto out;

	if (!EVP_EncryptInit_ex(ctx, EVP_aes_128_ecb(), NULL, key, NULL))
		goto out_ctx;
	EVP_CIPHER_CTX_set_padding(ctx, 0);

	while ((n = fread(input_buf, 1, sizeof(input_buf), input)) > 0) {
		if (n % BLOCK_SIZE != 0) {
			fprintf(stderr, "%s is not aligned to AES block size\n", input_path);
			goto out_ctx;
		}

		if (!EVP_EncryptUpdate(ctx, output_buf, &output_len,
				input_buf, (int)n))
			goto out_ctx;

		if (fwrite(output_buf, 1, output_len, output) != (size_t)output_len)
			goto out_ctx;
	}

	if (ferror(input))
		goto out_ctx;

	if (!EVP_EncryptFinal_ex(ctx, output_buf, &output_len))
		goto out_ctx;
	if (fwrite(output_buf, 1, output_len, output) != (size_t)output_len)
		goto out_ctx;

	status = 0;

out_ctx:
	EVP_CIPHER_CTX_free(ctx);
out:
	fclose(input);
	fclose(output);

	if (status < 0)
		fprintf(stderr, "cannot encrypt %s\n", input_path);

	return status;
}

static int encode(const char *name, int mode)
{
	uint8_t key[BLOCK_SIZE];
	char expanded[PATH_SIZE];
	char encrypted[PATH_SIZE];
	char dict[PATH_SIZE];
	char encrypted_dict[PATH_SIZE];

	if (make_path(expanded, name, ".expanded") < 0 ||
			make_path(encrypted, expanded, ".enc") < 0)
		return -1;

	if (RAND_bytes(key, sizeof(key)) != 1) {
		fprintf(stderr, "cannot generate AES key\n");
		return -1;
	}

	if (encrypt_file(expanded, encrypted, key) < 0)
		return -1;

	printf("encrypted: %s -> %s\n", expanded, encrypted);

	if (mode == 1) {
		if (make_path(dict, name, ".dict") < 0 ||
				make_path(encrypted_dict, dict, ".enc") < 0)
			return -1;

		if (encrypt_file(dict, encrypted_dict, key) < 0)
			return -1;

		printf("encrypted: %s -> %s\n", dict, encrypted_dict);
	}

	printf("the random key was not saved\n");
	return 0;
}

static void print_hex(FILE *file, const uint8_t block[BLOCK_SIZE])
{
	int i;

	for (i = 0; i < BLOCK_SIZE; i++)
		fprintf(file, "%02x", block[i]);
}

static int translate(const char *name, int mode)
{
	char source_path[PATH_SIZE];
	char table_path[PATH_SIZE];
	uint8_t block[BLOCK_SIZE];
	FILE *source;
	FILE *table;
	int i;

	if (mode == 1) {
		if (make_path(source_path, name, ".dict.enc") < 0)
			return -1;
	} else {
		if (make_path(source_path, name, ".expanded.enc") < 0)
			return -1;
	}

	if (make_path(table_path, name, ".table") < 0)
		return -1;

	source = open_file(source_path, "rb");
	if (!source)
		return -1;

	table = open_file(table_path, "w");
	if (!table) {
		fclose(source);
		return -1;
	}

	for (i = 0; i < DICT_SIZE; i++) {
		if (fread(block, 1, sizeof(block), source) != sizeof(block)) {
			fprintf(stderr, "dictionary is too short\n");
			fclose(source);
			fclose(table);
			return -1;
		}

		print_hex(table, block);
		fprintf(table, " %d\n", i);
	}

	fclose(source);
	fclose(table);
	printf("translation table: %s\n", table_path);
	return 0;
}

static int hex_digit(char c)
{
	if (c >= '0' && c <= '9')
		return c - '0';
	if (c >= 'a' && c <= 'f')
		return c - 'a' + 10;
	if (c >= 'A' && c <= 'F')
		return c - 'A' + 10;
	return -1;
}

static int parse_hex_block(const char *text, uint8_t block[BLOCK_SIZE])
{
	int high;
	int low;
	int i;

	if (strlen(text) != BLOCK_SIZE * 2)
		return -1;

	for (i = 0; i < BLOCK_SIZE; i++) {
		high = hex_digit(text[i * 2]);
		low = hex_digit(text[i * 2 + 1]);
		if (high < 0 || low < 0)
			return -1;
		block[i] = (uint8_t)((high << 4) | low);
	}

	return 0;
}

static int load_table(const char *path, struct table_entry table[DICT_SIZE])
{
	char hex[BLOCK_SIZE * 2 + 1];
	unsigned value;
	FILE *file;
	int i;

	file = open_file(path, "r");
	if (!file)
		return -1;

	for (i = 0; i < DICT_SIZE; i++) {
		if (fscanf(file, "%32s %u", hex, &value) != 2 || value > 255 ||
				parse_hex_block(hex, table[i].block) < 0) {
			fprintf(stderr, "bad table entry %d\n", i);
			fclose(file);
			return -1;
		}
		table[i].value = (uint8_t)value;
	}

	fclose(file);
	return 0;
}

static int find_byte(const struct table_entry table[DICT_SIZE],
		const uint8_t block[BLOCK_SIZE])
{
	int i;

	for (i = 0; i < DICT_SIZE; i++) {
		if (!memcmp(table[i].block, block, BLOCK_SIZE))
			return table[i].value;
	}

	return -1;
}

static int decode(const char *name, int mode)
{
	struct table_entry table[DICT_SIZE];
	char encrypted_path[PATH_SIZE];
	char table_path[PATH_SIZE];
	char output_path[PATH_SIZE];
	uint8_t block[BLOCK_SIZE];
	FILE *encrypted;
	FILE *output;
	long bytes = 0;
	size_t n;
	int value;
	int i;

	if (make_path(encrypted_path, name, ".expanded.enc") < 0 ||
			make_path(table_path, name, ".table") < 0 ||
			make_path(output_path, name, ".decoded") < 0)
		return -1;

	if (load_table(table_path, table) < 0)
		return -1;

	encrypted = open_file(encrypted_path, "rb");
	if (!encrypted)
		return -1;

	output = open_file(output_path, "wb");
	if (!output) {
		fclose(encrypted);
		return -1;
	}

	if (mode == 2) {
		for (i = 0; i < DICT_SIZE; i++) {
			if (fread(block, 1, sizeof(block), encrypted) != sizeof(block)) {
				fprintf(stderr, "encrypted dictionary is too short\n");
				fclose(encrypted);
				fclose(output);
				return -1;
			}
		}
	}

	while ((n = fread(block, 1, sizeof(block), encrypted)) != 0) {
		if (n != sizeof(block)) {
			fprintf(stderr, "incomplete block at the end of %s\n",
				encrypted_path);
			fclose(encrypted);
			fclose(output);
			return -1;
		}

		value = find_byte(table, block);
		if (value < 0) {
			fprintf(stderr, "block %ld is absent from the table\n", bytes);
			fclose(encrypted);
			fclose(output);
			return -1;
		}

		if (fputc(value, output) == EOF) {
			fprintf(stderr, "cannot write %s\n", output_path);
			fclose(encrypted);
			fclose(output);
			return -1;
		}
		bytes++;
	}

	if (ferror(encrypted)) {
		fprintf(stderr, "cannot read %s\n", encrypted_path);
		fclose(encrypted);
		fclose(output);
		return -1;
	}

	fclose(encrypted);
	fclose(output);
	printf("decoded data: %s (%ld bytes)\n", output_path, bytes);
	return 0;
}

static void usage(const char *program)
{
	fprintf(stderr, "usage: %s <prepare|encode|translate|decode> <file> "
		"[--mode 1|2]\n", program);
}

int main(int argc, char **argv)
{
	int mode = 1;
	int status;

	if (argc != 3 && argc != 5) {
		usage(argv[0]);
		return EXIT_FAILURE;
	}

	if (argc == 5) {
		if (strcmp(argv[3], "--mode") ||
				(strcmp(argv[4], "1") && strcmp(argv[4], "2"))) {
			usage(argv[0]);
			return EXIT_FAILURE;
		}
		mode = argv[4][0] - '0';
	}

	if (!strcmp(argv[1], "prepare"))
		status = prepare(argv[2], mode);
	else if (!strcmp(argv[1], "encode"))
		status = encode(argv[2], mode);
	else if (!strcmp(argv[1], "translate"))
		status = translate(argv[2], mode);
	else if (!strcmp(argv[1], "decode"))
		status = decode(argv[2], mode);
	else {
		usage(argv[0]);
		return EXIT_FAILURE;
	}

	return status == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
