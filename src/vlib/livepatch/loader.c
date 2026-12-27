/* SPDX-License-Identifier: Apache-2.0 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <elf.h>
#include <fcntl.h>
#include <pthread.h>
#include <errno.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>
#include <vlib/livepatch/runtime.h>

#define SIGNATURE_BYTES 64
#define BUILD_BYTES	32
#define MAX_PACKAGE	(64u << 20)

typedef struct
{
  const vpp_patch_t *patch;
  void *handle;
  int fd;
  u8 signature[SIGNATURE_BYTES];
  int references, resident;
} patch_image_t;

/* The helper works on a snapshot. Only the serialized maintenance process
   may claim a completed result and change the image catalogue. */
typedef struct
{
  char name[256];
  patch_image_t image;
  u8 signatures[VPP_LIVEPATCH_LIMIT][SIGNATURE_BYTES];
  u32 count, match;
  char error[256];
} patch_load_t;

enum
{
  LOAD_IDLE,
  LOAD_READING,
  LOAD_READY,
  LOAD_ABANDONED,
};

static int load_state;
static patch_load_t loader;
static patch_image_t *images;
static int directory = -1;
static EVP_PKEY *trusted_key;

static clib_error_t *
livepatch_config (vlib_main_t *vm, unformat_input_t *input)
{
  u8 *path = 0;
  if (unformat_check_input (input) == UNFORMAT_END_OF_INPUT)
    return 0;
  if (directory >= 0)
    return clib_error_return (0, "livepatch directory configured more than once");
  if (!unformat (input, "directory %s", &path) ||
      unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    {
      vec_free (path);
      return clib_error_return (0, "expected livepatch { directory <path> }");
    }
  int fd = open ((char *) path, O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
  vec_free (path);
  if (fd < 0)
    return clib_error_return_unix (0, "open livepatch directory");
  int key_fd = openat (fd, "trusted.pem", O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
  FILE *file = key_fd < 0 ? 0 : fdopen (key_fd, "r");
  EVP_PKEY *key = file ? PEM_read_PUBKEY (file, 0, 0, 0) : 0;
  if (file)
    fclose (file);
  else if (key_fd >= 0)
    close (key_fd);
  if (!key || EVP_PKEY_base_id (key) != EVP_PKEY_ED25519)
    {
      close (fd);
      EVP_PKEY_free (key);
      return clib_error_return (0, "expected Ed25519 public key in trusted.pem");
    }
  directory = fd;
  trusted_key = key;
  return 0;
}

VLIB_CONFIG_FUNCTION (livepatch_config, "livepatch");

static int
verify_signature (const u8 *data, size_t length)
{
  EVP_MD_CTX *ctx = EVP_MD_CTX_new ();
  int valid = ctx && EVP_DigestVerifyInit (ctx, 0, 0, 0, trusted_key) == 1 &&
	      EVP_DigestVerify (ctx, data, SIGNATURE_BYTES, data + SIGNATURE_BYTES,
				length - SIGNATURE_BYTES) == 1;
  EVP_MD_CTX_free (ctx);
  return valid;
}

/* A patch is a freestanding DSO. Reject implicit initialization and dependent
   libraries before dlopen can run constructors or register ordinary plugins. */
static int
check_image (const u8 *image, uword length)
{
  const Elf64_Ehdr *header = (const void *) image;
  if (memcmp (header->e_ident, ELFMAG, SELFMAG) || header->e_type != ET_DYN ||
      header->e_ident[EI_CLASS] != ELFCLASS64 || header->e_phentsize != sizeof (Elf64_Phdr) ||
      header->e_phoff > length || header->e_phoff % __alignof__ (Elf64_Phdr) ||
      header->e_phnum > (length - header->e_phoff) / sizeof (Elf64_Phdr))
    return 0;
  const Elf64_Phdr *segments = (const void *) (image + header->e_phoff);
  int dynamic = 0;
  for (u32 index = 0; index < header->e_phnum; index++)
    {
      const Elf64_Phdr *segment = segments + index;
      if (segment->p_type != PT_DYNAMIC)
	continue;
      if (++dynamic != 1 || segment->p_offset > length ||
	  segment->p_offset % __alignof__ (Elf64_Dyn) ||
	  segment->p_filesz > length - segment->p_offset)
	return 0;
      const Elf64_Dyn *entries = (const void *) (image + segment->p_offset);
      for (uword pos = 0; pos < segment->p_filesz / sizeof (*entries); pos++)
	switch (entries[pos].d_tag)
	  {
	  case DT_INIT:
	  case DT_INIT_ARRAY:
	  case DT_PREINIT_ARRAY:
	  case DT_NEEDED:
	  case DT_FINI:
	  case DT_FINI_ARRAY:
	    return 0;
	  }
    }
  return dynamic;
}

static const char *
load_image (patch_load_t *load, const u8 *image, size_t length)
{
  patch_image_t *item = &load->image;
  item->fd = memfd_create ("vpp-livepatch", MFD_CLOEXEC | MFD_ALLOW_SEALING);
  if (item->fd < 0)
    return "cannot create patch image";
  for (size_t offset = 0; offset < length;)
    {
      ssize_t count = write (item->fd, image + offset, length - offset);
      if (count < 0 && errno == EINTR)
	continue;
      if (count <= 0)
	return "cannot write patch image";
      offset += count;
    }
  if (fcntl (item->fd, F_ADD_SEALS, F_SEAL_WRITE | F_SEAL_GROW | F_SEAL_SHRINK | F_SEAL_SEAL) < 0)
    return "cannot seal patch image";

  /* Keep a unique loader pathname for each resident image. */
  char path[64];
  snprintf (path, sizeof (path), "/proc/self/fd/%d", item->fd);
  item->handle = dlopen (path, RTLD_NOW | RTLD_LOCAL);
  if (!item->handle)
    return dlerror ();
  item->patch = dlsym (item->handle, "vpp_livepatch_descriptor");
  if (!item->patch || item->patch->abi != VPP_LIVEPATCH_ABI || !item->patch->build ||
      strcmp (item->patch->build, VPP_PATCH_BUILD))
    return "incompatible patch descriptor";
  return 0;
}

static const char *
inspect_package (patch_load_t *load, const u8 *data, size_t length)
{
  if (!verify_signature (data, length))
    return "invalid patch signature";
  if (memcmp (data + SIGNATURE_BYTES, VPP_PATCH_BUILD, BUILD_BYTES))
    return "patch build mismatch";
  const u8 *image = data + SIGNATURE_BYTES + BUILD_BYTES;
  length -= SIGNATURE_BYTES + BUILD_BYTES;
  if (!check_image (image, length))
    return "invalid or non-freestanding patch image";
  for (u32 index = 0; index < load->count; index++)
    if (!memcmp (data, load->signatures[index], SIGNATURE_BYTES))
      {
	load->match = index;
	return 0;
      }
  if (load->count == VPP_LIVEPATCH_LIMIT)
    return "resident patch image limit reached";
  memcpy (load->image.signature, data, SIGNATURE_BYTES);
  return load_image (load, image, length);
}

static const char *
read_package (patch_load_t *load, int fd)
{
  struct stat info;
  if (fstat (fd, &info) || !S_ISREG (info.st_mode) || info.st_size > MAX_PACKAGE ||
      info.st_size < SIGNATURE_BYTES + BUILD_BYTES + (off_t) sizeof (Elf64_Ehdr))
    return "invalid patch file";

  size_t length = info.st_size;
  u8 *data = mmap (0, length, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  if (data == MAP_FAILED)
    return "cannot allocate patch buffer";
  size_t offset = 0;
  while (offset < length)
    {
      ssize_t count = read (fd, data + offset, length - offset);
      if (count < 0 && errno == EINTR)
	continue;
      if (count <= 0)
	break;
      offset += count;
    }
  const char *error = offset == length ? inspect_package (load, data, length) : "incomplete patch";
  munmap (data, length);
  return error;
}

static void
discard_load (void)
{
  if (loader.image.handle)
    dlclose (loader.image.handle);
  if (loader.image.fd >= 0)
    close (loader.image.fd);
  clib_atomic_store_rel_n (&load_state, LOAD_IDLE);
}

static void *
load_package (void *arg)
{
  /* OpenSSL and dlopen can use VPP's malloc interceptor. Do not link this
     short-lived pthread's TLS into the permanent clib_mem_main.threads list. */
  clib_mem_set_heap (clib_mem_main.main_heap);
  patch_load_t *load = arg;
  int fd = openat (directory, load->name, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
  const char *error = fd < 0 ? "cannot open patch" : read_package (load, fd);
  if (error)
    snprintf (load->error, sizeof (load->error), "%s", error);
  if (fd >= 0)
    close (fd);
  /* A timeout transfers ownership to us. Never leave a late fd or DSO
     waiting for another request to arrive. */
  if (clib_atomic_cmp_and_swap (&load_state, LOAD_READING, LOAD_READY) == LOAD_ABANDONED)
    discard_load ();
  return 0;
}

static int
start_load (void)
{
  pthread_t thread;
  pthread_attr_t attr;
  int rv = pthread_attr_init (&attr);
  if (rv)
    return rv;
  rv = pthread_attr_setdetachstate (&attr, PTHREAD_CREATE_DETACHED);
  if (!rv)
    {
      clib_atomic_store_rel_n (&load_state, LOAD_READING);
      rv = pthread_create (&thread, &attr, load_package, &loader);
      if (rv)
	clib_atomic_store_rel_n (&load_state, LOAD_IDLE);
    }
  pthread_attr_destroy (&attr);
  return rv;
}

void
vlib_patch_release (const vpp_patch_t *patch, int retain)
{
  patch_image_t *item;
  vec_foreach (item, images)
    if (item->patch == patch)
      {
	item->resident |= retain;
	if (--item->references == 0 && !item->resident)
	  {
	    dlclose (item->handle);
	    close (item->fd);
	    vec_del1 (images, item - images);
	  }
	return;
      }
}

static void
abandon_load (void)
{
  if (clib_atomic_cmp_and_swap (&load_state, LOAD_READING, LOAD_ABANDONED) == LOAD_READY)
    discard_load ();
}

static clib_error_t *
close_images (vlib_main_t *vm)
{
  /* Keep the helper's key and directory valid until process exit. */
  abandon_load ();
  if (clib_atomic_load_acq_n (&load_state) != LOAD_IDLE)
    return 0;
  patch_image_t *item;
  vec_foreach (item, images)
    close (item->fd);
  vec_free (images);
  if (directory >= 0)
    close (directory);
  EVP_PKEY_free (trusted_key);
  return 0;
}

VLIB_MAIN_LOOP_EXIT_FUNCTION (close_images);

clib_error_t *
vlib_patch_load (vlib_maintenance_job_t *job, const vpp_patch_t **patch)
{
  if (directory < 0)
    return clib_error_return (0, "livepatch directory not configured");
  if (clib_atomic_load_acq_n (&load_state) != LOAD_IDLE)
    return clib_error_return (0, "previous patch load still draining");
  loader = (patch_load_t) { .image.fd = -1, .count = vec_len (images), .match = ~0 };
  memcpy (loader.name, job->target, sizeof (loader.name));
  for (u32 index = 0; index < loader.count; index++)
    memcpy (loader.signatures[index], images[index].signature, SIGNATURE_BYTES);
  int rv = start_load ();
  if (rv)
    return clib_error_return (0, "cannot start patch loader: %d", rv);
  vlib_main_t *vm = vlib_get_main ();
  const f64 deadline = job->started + 60;
  while (1)
    {
      if (vlib_time_now (vm) >= deadline)
	{
	  abandon_load ();
	  return clib_error_return (0, "patch load timeout");
	}
      if (clib_atomic_load_acq_n (&load_state) == LOAD_READY)
	break;
      vlib_process_suspend (vm, 0.001);
    }
  if (loader.error[0])
    {
      discard_load ();
      return clib_error_return (0, "%s", loader.error);
    }
  patch_image_t *item;
  if (loader.match < loader.count)
    item = &images[loader.match];
  else
    {
      vec_add2 (images, item, 1);
      *item = loader.image;
    }
  item->references++;
  *patch = item->patch;
  clib_atomic_store_rel_n (&load_state, LOAD_IDLE);
  return 0;
}
