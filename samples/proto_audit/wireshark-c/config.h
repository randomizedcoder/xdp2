/* config.h — out-of-tree build stub
 *
 * In-tree, Wireshark's CMake generates config.h with the feature
 * macros of the build tree. The plugin build against the installed
 * wireshark-cli headers needs none of them; this empty stub only
 * satisfies packet-falcon.c's `#include "config.h"`.
 */
