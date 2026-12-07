/*
 * Fixed-arity wrappers for the libcurl entry points that ctypes cannot call
 * correctly on AArch64.
 *
 * `curl_easy_setopt` and `curl_easy_getinfo` are C variadic functions. ctypes
 * has no way to describe a variadic prototype, so libffi emits a non-variadic
 * call. The AArch64 AAPCS passes variadic arguments on the stack, while a
 * non-variadic call leaves them in registers; the value argument is therefore
 * read as zero and options such as CURLOPT_URL are silently not applied.
 *
 * These wrappers expose the same options through fixed-arity calls. Build this
 * file against the resolved libcurl shared library (the interop peer does so
 * only when its runtime probe detects the AArch64 behavior).
 */
#include <curl/curl.h>

int netz_curl_setopt_long(CURL *handle, int option, long value) {
  return curl_easy_setopt(handle, (CURLoption)option, value);
}

int netz_curl_setopt_str(CURL *handle, int option, const char *value) {
  return curl_easy_setopt(handle, (CURLoption)option, value);
}

int netz_curl_setopt_ptr(CURL *handle, int option, void *value) {
  return curl_easy_setopt(handle, (CURLoption)option, value);
}

int netz_curl_getinfo_long(CURL *handle, int info, long *out) {
  return curl_easy_getinfo(handle, (CURLINFO)info, out);
}

int netz_curl_getinfo_str(CURL *handle, int info, char **out) {
  return curl_easy_getinfo(handle, (CURLINFO)info, out);
}
