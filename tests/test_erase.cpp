// Which shapes erase accepts, which it refuses, and the same question for the
// reading side.
//
// Its own translation unit because what is established here is the surface
// rather than the arithmetic: that the length is read off the buffer when there
// is one to read, and that a type whose bytes are not the whole secret cannot
// reach erase_object at all.
//
//   make test
#include "ctsafe/ctsafe.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <string>
#include <type_traits>
#include <utility>
#include <vector>

#include "harness.hpp"

namespace {

// Whether erase accepts a shape at all, asked without compiling the call: a
// range that cannot be written is not a range of secret bytes, and a wider
// element type would turn a count of elements into a count of bytes.
template <typename T, typename = void>
struct erasable : std::false_type {};

template <typename T>
struct erasable<T, std::void_t<decltype(ctsafe::erase(std::declval<T&>()))>> : std::true_type {};

// The length travels with the buffer here as well as in the comparison: erase
// reads it off the data rather than taking it from the call site, which is
// where a key loses its tail.
void erase_over_a_range_takes_the_length_from_the_buffer() {
    std::vector<std::uint8_t> key(32, 0x5A);
    ctsafe::erase(key);
    CHECK(ctsafe::is_zero(key.data(), key.size()));

    std::array<std::uint8_t, 16> tag{};
    tag.fill(0xA5);
    ctsafe::erase(tag);
    CHECK(ctsafe::is_zero(tag.data(), tag.size()));

    std::string passphrase(24, 'x');
    ctsafe::erase(passphrase);
    CHECK(ctsafe::is_zero(passphrase.data(), passphrase.size()));

    std::uint8_t raw[8];
    for (std::uint8_t& byte : raw) byte = 0x11;
    ctsafe::erase(raw);
    CHECK(ctsafe::is_zero(raw, sizeof raw));

    // An empty range is answered without dereferencing anything to find out.
    std::vector<std::uint8_t> nothing;
    ctsafe::erase(nothing);
    CHECK(nothing.empty());
}

// The owning buffer is a range of writable bytes too, so the free function and
// erase_now() are the same clear spelled two ways.
void erase_over_a_range_reaches_an_owning_buffer() {
    ctsafe::secret_buffer owned(16);
    for (std::size_t i = 0; i < owned.size(); ++i) {
        owned.data()[i] = static_cast<std::uint8_t>(0x27 + i);
    }

    ctsafe::erase(owned);
    CHECK(ctsafe::is_zero(owned.data(), owned.size()));
    CHECK(owned.size() == 16);
}

void erase_refuses_what_it_cannot_write() {
    CHECK((erasable<std::vector<std::uint8_t>>::value));
    CHECK((erasable<std::array<std::uint8_t, 4>>::value));
    CHECK((erasable<std::string>::value));
    CHECK((erasable<std::uint8_t[4]>::value));
    CHECK((erasable<ctsafe::secret_buffer>::value));

    CHECK((!erasable<const std::vector<std::uint8_t>>::value));
    CHECK((!erasable<const std::array<std::uint8_t, 4>>::value));
    CHECK((!erasable<const std::uint8_t[4]>::value));
    CHECK((!erasable<std::array<std::uint16_t, 4>>::value));
}

// The check that a secret was cleared has the same problem erase has: a count
// retyped at the call site covers the head of the buffer and says nothing about
// its tail. The span overload reads the length off the data instead, and reading
// borrows nothing, so a const buffer is a span of one as well.
void is_zero_over_a_span_takes_the_length_from_the_buffer() {
    std::array<std::uint8_t, 16> key{};
    CHECK(ctsafe::is_zero(key));
    key[15] = 0x01;  // the byte a retyped length is most likely to miss
    CHECK(!ctsafe::is_zero(key));
    ctsafe::erase(key);
    CHECK(ctsafe::is_zero(key));

    std::vector<std::uint8_t> derived(32, 0x5A);
    CHECK(!ctsafe::is_zero(derived));
    ctsafe::erase(derived);
    CHECK(ctsafe::is_zero(derived));

    const std::uint8_t raw[4] = {0x00, 0x00, 0x00, 0x00};
    CHECK(ctsafe::is_zero(raw));
    const std::array<std::uint8_t, 8> cleared{};
    CHECK(ctsafe::is_zero(cleared));

    // A span of no bytes holds no byte that is not zero.
    std::vector<std::uint8_t> nothing;
    CHECK(ctsafe::is_zero(nothing));
    CHECK(ctsafe::is_zero(ctsafe::byte_view()));

    // And the guards answer through the same conversion as the comparison.
    ctsafe::secret_buffer owned(8);
    CHECK(ctsafe::is_zero(owned));
    owned.data()[7] = 0x01;
    CHECK(!ctsafe::is_zero(owned));
    owned.erase_now();
    CHECK(ctsafe::is_zero(owned));

    std::array<std::uint8_t, 8> borrowed{};
    borrowed.fill(0x11);
    {
        ctsafe::secret_span secret(borrowed);
        CHECK(!ctsafe::is_zero(secret));
    }
    CHECK(ctsafe::is_zero(borrowed));
}

// erase_object takes the size from the type, which is the right size only for a
// type whose bytes are all there is to it. A std::vector of key material would
// have its pointer zeroed and its secret left in the allocation, so types that
// keep something elsewhere do not compile — which cannot be checked from inside
// a test, and is pinned here by the types that do.
void erase_object_takes_the_size_from_the_type() {
    struct session {
        std::array<std::uint8_t, 32> key;
        std::array<std::uint8_t, 16> tag;
    };
    static_assert(std::is_trivially_copyable<session>::value,
                  "a struct of byte arrays is the shape erase_object is for");
    static_assert(!std::is_trivially_copyable<std::vector<std::uint8_t>>::value,
                  "a vector keeps the secret elsewhere, so erase_object refuses it");

    session s{};
    s.key.fill(0x5A);
    s.tag.fill(0xA5);
    ctsafe::erase_object(s);
    CHECK(ctsafe::is_zero(&s, sizeof s));

    std::uint64_t counter = 0xDEADBEEFCAFEF00DULL;
    ctsafe::erase_object(counter);
    CHECK(counter == 0);
}

}  // namespace

int main() {
    erase_over_a_range_takes_the_length_from_the_buffer();
    erase_over_a_range_reaches_an_owning_buffer();
    erase_refuses_what_it_cannot_write();
    is_zero_over_a_span_takes_the_length_from_the_buffer();
    erase_object_takes_the_size_from_the_type();
    return harness::report("ctsafe erase surface");
}
