/* SPDX-License-Identifier: Apache-2.0 */
#ifndef included_vlib_livepatch_patch_h
#define included_vlib_livepatch_patch_h
#include <stdint.h>

#define VPP_LIVEPATCH_ABI   1
#define VPP_LIVEPATCH_LIMIT 256
typedef struct
{
  const char *name;
  const char *signature; /* "node" or exact signature from the compiler inventory */
  void *replacement;
} vpp_patch_target_t;

typedef struct
{
  uint32_t abi;
  const char *id;
  const char *build;
  const char *const *requires_ids; /* null terminated, optional */
  uint32_t count;
  const vpp_patch_target_t *targets;
  int (*prepare) (void);
  int (*migrate) (void); /* positive if more work, zero on completion, negative on failure */
  int (*activate) (void);
  int (*revert) (void);
  void (*retire) (void);
} vpp_patch_t;

struct vlib_main_t;
struct vlib_node_runtime_t;
struct vlib_frame_t;
uintptr_t vlib_patch_call_original (struct vlib_main_t *, struct vlib_node_runtime_t *,
				    struct vlib_frame_t *) __attribute__ ((visibility ("default")));

/* Pin on enqueue, execute each non-yielding callback under its pinned table,
   release after completion or cancellation. External threads acquire the
   published generation. VLIB threads can capture their local generation. */
typedef struct vlib_patch_token vlib_patch_token_t;
vlib_patch_token_t *vlib_patch_acquire (int external) __attribute__ ((visibility ("default")));
void vlib_patch_invoke (vlib_patch_token_t *, void (*callback) (void *), void *data)
  __attribute__ ((visibility ("default")));
void vlib_patch_release_token (vlib_patch_token_t *) __attribute__ ((visibility ("default")));

extern const vpp_patch_t vpp_livepatch_descriptor __attribute__ ((visibility ("default")));
#endif
