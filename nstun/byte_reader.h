#ifndef NSTUN_BYTE_READER_H_
#define NSTUN_BYTE_READER_H_

#include <arpa/inet.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include <span>
#include <type_traits>

namespace nstun {

/*
 * Bounds-checked, alignment-safe cursor over a contiguous byte span.
 *
 * Keeps the remaining pointer and length bound together in a single object so
 * packet parsers cannot drift out of sync or index past the end of untrusted
 * guest/proxy buffers. All typed reads copy via memcpy() to avoid unaligned
 * pointer dereferences and strict-aliasing violations.
 */
class ByteReader {
public:
	constexpr explicit ByteReader(std::span<const uint8_t> data) : rem_(data) {}

	constexpr size_t remaining() const {
		return rem_.size();
	}

	constexpr bool empty() const {
		return rem_.empty();
	}

	constexpr std::span<const uint8_t> rest() const {
		return rem_;
	}

	constexpr const uint8_t* data() const {
		return rem_.data();
	}

	bool truncate(size_t max_len) {
		if (max_len > rem_.size()) {
			return false;
		}
		rem_ = rem_.first(max_len);
		return true;
	}

	bool skip(size_t n) {
		if (n > rem_.size()) {
			return false;
		}
		rem_ = rem_.subspan(n);
		return true;
	}

	bool peek_bytes(size_t n, std::span<const uint8_t>* out) const {
		if (out == nullptr || n > rem_.size()) {
			return false;
		}
		*out = rem_.first(n);
		return true;
	}

	bool read_bytes(size_t n, std::span<const uint8_t>* out) {
		if (out == nullptr || n > rem_.size()) {
			return false;
		}
		*out = rem_.first(n);
		rem_ = rem_.subspan(n);
		return true;
	}

	bool peek_u8(uint8_t* out) const {
		if (out == nullptr || rem_.empty()) {
			return false;
		}
		*out = rem_[0];
		return true;
	}

	bool read_u8(uint8_t* out) {
		if (!peek_u8(out)) {
			return false;
		}
		rem_ = rem_.subspan(1);
		return true;
	}

	bool read_be16(uint16_t* out) {
		if (out == nullptr) {
			return false;
		}
		uint16_t raw = 0;
		if (!read_struct(&raw)) {
			return false;
		}
		*out = ntohs(raw);
		return true;
	}

	bool read_be32(uint32_t* out) {
		if (out == nullptr) {
			return false;
		}
		uint32_t raw = 0;
		if (!read_struct(&raw)) {
			return false;
		}
		*out = ntohl(raw);
		return true;
	}

	template <typename T>
	bool peek_struct(T* out) const {
		static_assert(std::is_trivially_copyable_v<T>,
		    "ByteReader::peek_struct requires a trivially copyable type");
		if (out == nullptr || rem_.size() < sizeof(T)) {
			return false;
		}
		memcpy(out, rem_.data(), sizeof(T));
		return true;
	}

	template <typename T>
	bool read_struct(T* out) {
		if (!peek_struct(out)) {
			return false;
		}
		rem_ = rem_.subspan(sizeof(T));
		return true;
	}

private:
	std::span<const uint8_t> rem_;
};

}  // namespace nstun

#endif /* NSTUN_BYTE_READER_H_ */
