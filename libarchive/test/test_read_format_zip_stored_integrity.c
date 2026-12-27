/*-
 * Copyright (c) 2026 Manoj Kumar
 * All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 *
 * THIS SOFTWARE IS PROVIDED BY THE AUTHOR(S) ``AS IS'' AND ANY EXPRESS OR
 * IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES
 * OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED.
 * IN NO EVENT SHALL THE AUTHOR(S) BE LIABLE FOR ANY DIRECT, INDIRECT,
 * INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT
 * NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE,
 * DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY
 * THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
 * (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF
 * THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
 */
#include "test.h"

#include <string.h>

static size_t
le16(const char *p)
{
	return ((unsigned char)p[0] | ((unsigned char)p[1] << 8));
}

static int
write_stored_zip(char *buff, size_t buffsize, size_t *used,
    const char *name, const char *data, size_t datalen, int aes)
{
	struct archive *a;
	struct archive_entry *ae;

	a = archive_write_new();
	assert(a != NULL);
	assertEqualIntA(a, ARCHIVE_OK, archive_write_set_format_zip(a));
	assertEqualIntA(a, ARCHIVE_OK, archive_write_add_filter_none(a));
	assertEqualIntA(a, ARCHIVE_OK,
	    archive_write_set_options(a, "zip:compression=store"));
	if (aes) {
		if (ARCHIVE_OK != archive_write_set_options(a,
		    "zip:encryption=aes256")) {
			archive_write_free(a);
			return (-1);
		}
		assertEqualIntA(a, ARCHIVE_OK,
		    archive_write_set_passphrase(a, "password"));
	}
	assertEqualIntA(a, ARCHIVE_OK,
	    archive_write_open_memory(a, buff, buffsize, used));
	ae = archive_entry_new();
	assert(ae != NULL);
	archive_entry_copy_pathname(ae, name);
	archive_entry_set_mode(ae, AE_IFREG | 0644);
	archive_entry_set_size(ae, datalen);
	assertEqualIntA(a, ARCHIVE_OK, archive_write_header(a, ae));
	if (datalen > 0)
		assertEqualInt(datalen, archive_write_data(a, data, datalen));
	archive_entry_free(ae);
	assertEqualIntA(a, ARCHIVE_OK, archive_write_close(a));
	assertEqualInt(ARCHIVE_OK, archive_write_free(a));
	return (0);
}

static void
read_exact(const char *buff, size_t used, int seekable, int aes,
    size_t datalen, int expect_fail, const char *expect_error)
{
	struct archive *a;
	struct archive_entry *ae;
	char *rbuff;
	ssize_t r;

	rbuff = malloc(datalen + 1);
	assert(rbuff != NULL);

	a = archive_read_new();
	assert(a != NULL);
	assertEqualIntA(a, ARCHIVE_OK, archive_read_support_filter_all(a));
	if (seekable)
		assertEqualIntA(a, ARCHIVE_OK,
		    archive_read_support_format_zip_seekable(a));
	else
		assertEqualIntA(a, ARCHIVE_OK,
		    archive_read_support_format_zip_streamable(a));
	if (aes)
		assertEqualIntA(a, ARCHIVE_OK,
		    archive_read_add_passphrase(a, "password"));
	if (seekable)
		assertEqualIntA(a, ARCHIVE_OK,
		    read_open_memory_seek(a, buff, used, 3));
	else
		assertEqualIntA(a, ARCHIVE_OK,
		    read_open_memory(a, buff, used, 3));
	assertEqualIntA(a, ARCHIVE_OK, archive_read_next_header(a, &ae));
	assertEqualInt(datalen, archive_entry_size(ae));

	r = archive_read_data(a, rbuff, datalen == 0 ? 1 : datalen);
	if (expect_fail) {
		assertEqualIntA(a, ARCHIVE_FAILED, r);
		assert(archive_error_string(a) != NULL);
		if (archive_error_string(a) != NULL)
			assert(strstr(archive_error_string(a), expect_error)
			    != NULL);
	} else {
		assertEqualInt(datalen == 0 ? 0 : (ssize_t)datalen, r);
	}

	assertEqualIntA(a, ARCHIVE_OK, archive_read_close(a));
	assertEqualInt(ARCHIVE_OK, archive_read_free(a));
	free(rbuff);
}

DEFINE_TEST(test_read_format_zip_stored_integrity)
{
	static const char data[] = "stored payload";
	const size_t datalen = sizeof(data) - 1;
	char *buff;
	size_t buffsize = 4096, used, i, payload;

	buff = malloc(buffsize);
	assert(buff != NULL);

	/* A stored entry whose body no longer matches the recorded CRC. */
	assertEqualInt(0, write_stored_zip(buff, buffsize, &used,
	    "file", data, datalen, 0));
	payload = 30 + le16(buff + 26) + le16(buff + 28);
	assert(payload + datalen <= used);
	buff[payload] ^= 0x01;

	/* libarchive's zip writer sets length-at-end, so the seekable
	 * reader is the one that learns the size from the central directory. */
	read_exact(buff, used, 1, 0, datalen, 1, "ZIP bad CRC");

	/* An empty stored entry with a non-zero CRC. */
	assertEqualInt(0, write_stored_zip(buff, buffsize, &used,
	    "empty", "", 0, 0));
	/* Local-header CRC32 sits at offset 14. */
	buff[14] ^= 0x01;
	/* Keep the central-directory CRC in sync so the reader uses it. */
	for (i = 0; i + 4 < used; i++) {
		if (buff[i] == 'P' && buff[i + 1] == 'K'
		    && buff[i + 2] == 1 && buff[i + 3] == 2) {
			buff[i + 16] ^= 0x01;
			break;
		}
	}
	read_exact(buff, used, 1, 0, 0, 1, "ZIP bad CRC");

	/* WinZip AES stored entry with a damaged authentication code. */
	if (write_stored_zip(buff, buffsize, &used,
	    "file", data, datalen, 1) == 0) {
		size_t hmac = 30 + le16(buff + 26) + le16(buff + 28)
		    + 16 + 2 + datalen;
		assert(hmac + 10 <= used);
		buff[hmac] ^= 0x01;
		read_exact(buff, used, 1, 1, datalen, 1,
		    "ZIP bad Authentication code");
	} else {
		skipping("This system does not have cryptographic library");
	}

	free(buff);
}
