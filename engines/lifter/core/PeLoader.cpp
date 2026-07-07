// Minimal PE loader — maps the primary executable section of a PE file
// into a flat buffer for the lift driver. Header parsing only; no imports.
#include "meru_lifter/Internal.hpp"

#include <cstring>
#include <fstream>

namespace meru::lifter {

namespace {

std::uint16_t rd16(const std::vector<std::uint8_t> &b, std::size_t o) {
  return static_cast<std::uint16_t>(b[o] | (b[o + 1] << 8));
}
std::uint32_t rd32(const std::vector<std::uint8_t> &b, std::size_t o) {
  return static_cast<std::uint32_t>(b[o] | (b[o + 1] << 8) | (b[o + 2] << 16) |
                                    (b[o + 3] << 24));
}

}  // namespace

// Returns the mapped code bytes plus the image base VA via out-params.
// On failure returns an empty vector.
std::vector<std::uint8_t> load_pe_code(const std::string &path,
                                       std::uint64_t *image_base,
                                       std::uint64_t *code_rva) {
  std::ifstream f(path, std::ios::binary);
  if (!f) return {};
  std::vector<std::uint8_t> buf((std::istreambuf_iterator<char>(f)),
                                std::istreambuf_iterator<char>());
  if (buf.size() < 0x40 || buf[0] != 'M' || buf[1] != 'Z') return {};

  std::uint32_t pe_off = rd32(buf, 0x3C);
  if (pe_off + 0x18 >= buf.size()) return {};
  if (std::memcmp(&buf[pe_off], "PE\0\0", 4) != 0) return {};

  std::uint16_t n_sections = rd16(buf, pe_off + 6);
  std::uint16_t opt_size = rd16(buf, pe_off + 20);
  std::size_t opt_off = pe_off + 24;
  bool pe32plus = rd16(buf, opt_off) == 0x20b;

  std::uint64_t base =
      pe32plus ? (rd32(buf, opt_off + 24) |
                  (static_cast<std::uint64_t>(rd32(buf, opt_off + 28)) << 32))
               : rd32(buf, opt_off + 28);
  if (image_base) *image_base = base;

  std::size_t sec_off = opt_off + opt_size;
  // Find the first executable (code) section.
  for (std::uint16_t i = 0; i < n_sections; ++i) {
    std::size_t s = sec_off + i * 40;
    if (s + 40 > buf.size()) break;
    std::uint32_t chars = rd32(buf, s + 36);
    std::uint32_t vsize = rd32(buf, s + 8);
    std::uint32_t vrva = rd32(buf, s + 12);
    std::uint32_t rawptr = rd32(buf, s + 20);
    std::uint32_t rawsize = rd32(buf, s + 16);
    const std::uint32_t IMAGE_SCN_MEM_EXECUTE = 0x20000000;
    if (chars & IMAGE_SCN_MEM_EXECUTE) {
      std::uint32_t take = vsize < rawsize ? vsize : rawsize;
      if (rawptr + take > buf.size()) take = static_cast<std::uint32_t>(buf.size() - rawptr);
      if (code_rva) *code_rva = vrva;
      return std::vector<std::uint8_t>(buf.begin() + rawptr,
                                       buf.begin() + rawptr + take);
    }
  }
  return {};
}

}  // namespace meru::lifter
