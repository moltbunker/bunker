// Expose one connected Unix descriptor only after verifying the kernel's peer
// credentials. No Node internals, HTTP framing, file access or keys here.
#ifdef __linux__
#define _GNU_SOURCE
#endif
#define NAPI_VERSION 8
#include <node_api.h>
#include <fcntl.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

static napi_value connect_peer(napi_env env, napi_callback_info info) {
  size_t argc = 2, length = 0, copied = 0;
  napi_value args[2], result;
  struct sockaddr_un addr = {.sun_family = AF_UNIX};
  if (napi_get_cb_info(env, info, &argc, args, NULL, NULL) != napi_ok ||
      argc != 1 ||
      napi_get_value_string_utf8(env, args[0], NULL, 0, &length) != napi_ok ||
      length < 2 || length > 102 || length >= sizeof(addr.sun_path) ||
      napi_get_value_string_utf8(env, args[0], addr.sun_path,
                                 sizeof(addr.sun_path), &copied) != napi_ok ||
      copied != length || addr.sun_path[0] != '/' ||
      strlen(addr.sun_path) != length) {
    napi_throw_error(env, "DENIED", "Invalid local endpoint");
    return NULL;
  }
#ifdef __APPLE__
  addr.sun_len = sizeof(addr);
  int fd = socket(AF_UNIX, SOCK_STREAM, 0);
  if (fd < 0 || fcntl(fd, F_SETFD, FD_CLOEXEC) < 0 ||
      fcntl(fd, F_SETFL, O_NONBLOCK) < 0)
    goto unavailable;
#elif defined(__linux__)
  int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
  if (fd < 0)
    goto unavailable;
#else
#error "Unsupported Unix credential API"
#endif
  if (connect(fd, (const struct sockaddr *)&addr, sizeof(addr)) != 0)
    goto unavailable;
#ifdef __APPLE__
  uid_t uid;
  gid_t gid;
  if (getpeereid(fd, &uid, &gid) != 0 || uid != geteuid())
    goto denied;
#else
  struct ucred peer;
  socklen_t size = sizeof(peer);
  if (getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &peer, &size) != 0 ||
      size != sizeof(peer) || peer.uid != geteuid())
    goto denied;
#endif
  if (napi_create_int32(env, fd, &result) != napi_ok)
    goto unavailable;
  return result;

denied:
  close(fd);
  napi_throw_error(env, "DENIED", "Local peer rejected");
  return NULL;

unavailable:
  if (fd >= 0)
    close(fd);
  napi_throw_error(env, "UNAVAILABLE", "Local peer unavailable");
  return NULL;
}

NAPI_MODULE_INIT() {
  napi_value fn;
  if (napi_create_function(env, "connectPeer", NAPI_AUTO_LENGTH, connect_peer,
                           NULL, &fn) != napi_ok ||
      napi_set_named_property(env, exports, "connectPeer", fn) != napi_ok)
    return NULL;
  return exports;
}
