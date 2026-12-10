// The owning guard: secret_buffer allocates the bytes it clears.
//
// Its own translation unit because what has to be established here is
// ownership — who erases, who frees, and what a move leaves behind — rather
// than the arithmetic the suites beside it cover.
//
//   make test
#include "ctsafe/ctsafe.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <type_traits>
#include <utility>

#include "harness.hpp"

namespace {

// Widths that are not a whole number of words as well as round ones: a buffer
// handed out half-initialised would leak whatever the allocator last left
// there, and the head and tail of a zeroing loop are where that happens.
void a_new_buffer_is_zeroed_at_every_width() {
    const std::size_t widths[] = {1, 2, 3, 7, 8, 9, 15, 16, 31, 33, 64};

    int wrong = 0;
    for (std::size_t width : widths) {
        ctsafe::secret_buffer buffer(width);
        if (buffer.size() != width) ++wrong;
        if (buffer.empty()) ++wrong;
        if (buffer.data() == nullptr) ++wrong;
        if (!ctsafe::is_zero(buffer.data(), buffer.size())) ++wrong;
    }
    CHECK(wrong == 0);
}

// The empty state is also the state a failed allocation lands in, so whatever
// is harmless on a live buffer has to be harmless here.
void a_buffer_of_no_bytes_allocates_nothing() {
    ctsafe::secret_buffer nothing;
    CHECK(nothing.empty());
    CHECK(nothing.data() == nullptr);

    ctsafe::secret_buffer requested(0);
    CHECK(requested.empty());
    CHECK(requested.data() == nullptr);
    requested.erase_now();
    requested.reset();
    CHECK(requested.empty());
}

// erase_now keeps the allocation: a buffer about to hold a different secret is
// reused rather than reallocated, because a reallocation is the copy nobody
// names any more.
void erase_now_clears_the_bytes_and_keeps_the_allocation() {
    ctsafe::secret_buffer buffer(32);
    for (std::size_t i = 0; i < buffer.size(); ++i) {
        buffer.data()[i] = static_cast<std::uint8_t>(0x5A + i);
    }
    const std::uint8_t* allocated = buffer.data();
    CHECK(!ctsafe::is_zero(buffer.data(), buffer.size()));

    buffer.erase_now();
    CHECK(buffer.data() == allocated);
    CHECK(buffer.size() == 32);
    CHECK(ctsafe::is_zero(buffer.data(), buffer.size()));

    buffer.erase_now();  // an already-zero buffer costs the same
    CHECK(ctsafe::is_zero(buffer.data(), buffer.size()));
}

// reset is the moment the erase exists for. A test cannot read those bytes
// afterwards — they belong to the allocator again — so what is pinned here is
// the state reset leaves behind, and that it can be spelled twice.
void reset_leaves_an_empty_buffer() {
    ctsafe::secret_buffer buffer(16);
    buffer.data()[0] = 0xA5;

    buffer.reset();
    CHECK(buffer.empty());
    CHECK(buffer.data() == nullptr);
    buffer.reset();
    CHECK(buffer.empty());

    buffer = ctsafe::secret_buffer(8);
    CHECK(buffer.size() == 8);
    CHECK(ctsafe::is_zero(buffer.data(), buffer.size()));
}

// Moving hands the allocation over rather than copying it: one buffer owes the
// erase afterwards, and it is not the source.
void moving_hands_over_the_bytes_and_the_duty() {
    ctsafe::secret_buffer source(24);
    source.data()[0] = 0x11;
    source.data()[23] = 0x22;
    const std::uint8_t* allocated = source.data();

    ctsafe::secret_buffer taken(std::move(source));
    CHECK(source.empty());
    CHECK(source.data() == nullptr);
    CHECK(taken.data() == allocated);
    CHECK(taken.size() == 24);
    CHECK(taken.data()[0] == 0x11);
    CHECK(taken.data()[23] == 0x22);

    ctsafe::secret_buffer assigned(8);
    assigned = std::move(taken);
    CHECK(taken.empty());
    CHECK(assigned.data() == allocated);
    CHECK(assigned.size() == 24);
    CHECK(assigned.data()[23] == 0x22);
}

// Spelling the self-assignment at the call site is a warning this build turns
// into an error, so the move goes through a function that cannot tell the two
// references apart — which is also how it reaches the library in real code.
void move_assign(ctsafe::secret_buffer& into, ctsafe::secret_buffer& from) noexcept {
    into = std::move(from);
}

// A buffer moved onto itself keeps its allocation: resetting first would free
// the memory and then take the pointer to it.
void moving_a_buffer_onto_itself_keeps_the_bytes() {
    ctsafe::secret_buffer buffer(8);
    buffer.data()[0] = 0x5A;
    const std::uint8_t* allocated = buffer.data();

    move_assign(buffer, buffer);
    CHECK(buffer.data() == allocated);
    CHECK(buffer.size() == 8);
    CHECK(buffer.data()[0] == 0x5A);
}

void a_secret_buffer_owns_its_bytes_alone() {
    CHECK((!std::is_copy_constructible<ctsafe::secret_buffer>::value));
    CHECK((!std::is_copy_assignable<ctsafe::secret_buffer>::value));
    CHECK((std::is_move_constructible<ctsafe::secret_buffer>::value));
    CHECK((std::is_move_assignable<ctsafe::secret_buffer>::value));

    // A length is not a buffer: the constructor is explicit, so a number
    // cannot turn into an allocation at a call site that wanted bytes.
    CHECK((!std::is_convertible<std::size_t, ctsafe::secret_buffer>::value));
}

// The comparison a secret is held for, over bytes the library owns: the buffer
// converts to byte_view, so the length travels with the data and a tag of the
// wrong size is rejected rather than compared against a prefix.
void a_secret_buffer_compares_as_bytes() {
    ctsafe::secret_buffer key(16);
    for (std::size_t i = 0; i < key.size(); ++i) key.data()[i] = 0xA5;

    std::array<std::uint8_t, 16> presented{};
    presented.fill(0xA5);
    std::array<std::uint8_t, 15> shorter{};
    shorter.fill(0xA5);

    CHECK(ctsafe::equals(key, presented));
    CHECK(ctsafe::equals_mask(key, presented) == 0xFF);
    CHECK(!ctsafe::equals(key, shorter));
    CHECK(ctsafe::equals_mask(key, shorter) == 0x00);

    presented[15] ^= 0x01;
    CHECK(!ctsafe::equals(key, presented));
    CHECK(ctsafe::equals_mask(key, presented) == 0x00);
}

// The bytes are writable, so a derived key lands in the buffer directly rather
// than in a second place that would also need erasing.
void a_secret_buffer_is_the_destination_of_a_masked_copy() {
    ctsafe::secret_buffer session(32);
    std::array<std::uint8_t, 32> derived{};
    derived.fill(0x27);

    ctsafe::copy_if(0x00, session.data(), derived.data(), session.size());
    CHECK(ctsafe::is_zero(session.data(), session.size()));

    ctsafe::copy_if(0xFF, session.data(), derived.data(), session.size());
    CHECK(ctsafe::equals(session, derived));
}

}  // namespace

int main() {
    a_new_buffer_is_zeroed_at_every_width();
    a_buffer_of_no_bytes_allocates_nothing();
    erase_now_clears_the_bytes_and_keeps_the_allocation();
    reset_leaves_an_empty_buffer();
    moving_hands_over_the_bytes_and_the_duty();
    moving_a_buffer_onto_itself_keeps_the_bytes();
    a_secret_buffer_owns_its_bytes_alone();
    a_secret_buffer_compares_as_bytes();
    a_secret_buffer_is_the_destination_of_a_masked_copy();
    return harness::report("ctsafe secret buffer");
}
