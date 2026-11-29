// The edges of what the last few changes added: a mask that is neither 0xFF nor
// 0x00, widths where the loop has a head and a tail, the bytes just past a
// length, and the duties a secret_span hands over.
//
// Its own translation unit because these are failure modes rather than
// behaviour, and the two suites beside it stay readable for being about what
// the routines do when they are used as intended.
//
//   make test
#include "ctsafe/ctsafe.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <type_traits>
#include <utility>
#include <vector>

#include "harness.hpp"

namespace {

// Reproducible, so a failure names the same values on the next run.
class lcg {
public:
    explicit lcg(std::uint64_t seed) noexcept : state_(seed) {}

    std::uint8_t byte() noexcept {
        state_ = state_ * 6364136223846793005ULL + 1442695040888963407ULL;
        return static_cast<std::uint8_t>(state_ >> 56);
    }

    void fill(std::uint8_t* out, std::size_t length) noexcept {
        for (std::size_t i = 0; i < length; ++i) out[i] = byte();
    }

private:
    std::uint64_t state_;
};

// A mask is 0xFF or 0x00, and the routines are arithmetic rather than a test:
// handed anything else they mix the two sides bit by bit. That is documented
// rather than guarded, so it is pinned here — a later version that rejected a
// partial mask would have to branch on the mask to notice it.
void a_partial_mask_mixes_the_two_sides_bit_by_bit() {
    CHECK(ctsafe::detail::hide(0x0F) == 0x0F);

    std::array<std::uint8_t, 4> ones{};
    ones.fill(0xFF);
    std::array<std::uint8_t, 4> zeroes{};
    std::array<std::uint8_t, 4> out{};

    ctsafe::select(0x0F, out.data(), ones.data(), zeroes.data(), out.size());
    int wrong = 0;
    for (std::uint8_t byte : out) {
        if (byte != 0x0F) ++wrong;
    }
    CHECK(wrong == 0);

    // copy_if is select with the destination as the false side, so a partial
    // mask leaves the destination holding a blend of both.
    std::array<std::uint8_t, 4> destination{};
    destination.fill(0xA5);
    std::array<std::uint8_t, 4> source{};
    source.fill(0x5A);
    ctsafe::copy_if(0x0F, destination.data(), source.data(), destination.size());
    wrong = 0;
    for (std::uint8_t byte : destination) {
        if (byte != 0xAA) ++wrong;  // (0x5A & 0x0F) | (0xA5 & 0xF0)
    }
    CHECK(wrong == 0);

    // And the exchange moves only the bits the mask names.
    std::array<std::uint8_t, 4> left{};
    left.fill(0xFF);
    std::array<std::uint8_t, 4> right{};
    ctsafe::swap_if(0x0F, left.data(), right.data(), left.size());
    wrong = 0;
    for (std::size_t i = 0; i < left.size(); ++i) {
        if (left[i] != 0xF0) ++wrong;
        if (right[i] != 0x0F) ++wrong;
    }
    CHECK(wrong == 0);
}

// Widths that are not a whole number of words, and the bytes immediately after
// the length: a loop the compiler unrolls or vectorises has a head and a tail
// that the round widths elsewhere never reach, and an exchange that ran one byte
// long would corrupt a buffer rather than leak one.
void swap_if_touches_exactly_the_bytes_it_was_given() {
    lcg rng(0x737761700ULL);
    const std::size_t widths[] = {0, 1, 2, 3, 7, 8, 9, 15, 16, 31, 33};

    int wrong = 0;
    for (std::size_t width : widths) {
        std::array<std::uint8_t, 48> left{};
        std::array<std::uint8_t, 48> right{};
        rng.fill(left.data(), left.size());
        rng.fill(right.data(), right.size());
        const auto left_before = left;
        const auto right_before = right;

        ctsafe::swap_if(0xFF, left.data(), right.data(), width);
        for (std::size_t i = 0; i < left.size(); ++i) {
            const bool inside = i < width;
            if (left[i] != (inside ? right_before[i] : left_before[i])) ++wrong;
            if (right[i] != (inside ? left_before[i] : right_before[i])) ++wrong;
        }

        const auto left_exchanged = left;
        const auto right_exchanged = right;
        ctsafe::swap_if(0x00, left.data(), right.data(), width);
        if (left != left_exchanged) ++wrong;
        if (right != right_exchanged) ++wrong;
    }
    CHECK(wrong == 0);
}

// Two halves of one allocation are two buffers that do not overlap, which is
// the shape a ladder holding both candidates in one array actually has.
void swap_if_exchanges_two_halves_of_one_buffer() {
    std::array<std::uint8_t, 16> buffer{};
    for (std::size_t i = 0; i < buffer.size(); ++i) {
        buffer[i] = static_cast<std::uint8_t>(0x10 + i);
    }
    const auto before = buffer;

    ctsafe::swap_if(0xFF, buffer.data(), buffer.data() + 8, 8);

    int wrong = 0;
    for (std::size_t i = 0; i < 8; ++i) {
        if (buffer[i] != before[i + 8]) ++wrong;
        if (buffer[i + 8] != before[i]) ++wrong;
    }
    CHECK(wrong == 0);
}

// The destination may be one of the inputs, and both inputs may be the same
// buffer: then the mask decides nothing and every byte is rewritten with what
// it already held.
void a_masked_copy_onto_itself_changes_nothing() {
    std::array<std::uint8_t, 8> buffer{};
    buffer.fill(0x5A);
    const auto before = buffer;

    ctsafe::copy_if(0xFF, buffer.data(), buffer.data(), buffer.size());
    CHECK(ctsafe::equals(buffer, before));
    ctsafe::copy_if(0x00, buffer.data(), buffer.data(), buffer.size());
    CHECK(ctsafe::equals(buffer, before));

    std::array<std::uint8_t, 8> out{};
    ctsafe::select(0x00, out.data(), buffer.data(), buffer.data(), out.size());
    CHECK(ctsafe::equals(out, before));
    ctsafe::select(0xFF, out.data(), buffer.data(), buffer.data(), out.size());
    CHECK(ctsafe::equals(out, before));
}

// A length of zero is answered without reading a byte, which is why the
// pointers are allowed to be valid-and-different or null, and why the answers
// cannot come from the contents.
void zero_length_is_answered_before_a_byte_is_read() {
    std::array<std::uint8_t, 4> a{0x01, 0x02, 0x03, 0x04};
    std::array<std::uint8_t, 4> b{0xF1, 0xF2, 0xF3, 0xF4};

    CHECK(ctsafe::equals_mask(a.data(), b.data(), 0) == 0xFF);
    CHECK(ctsafe::equals(a.data(), b.data(), 0));
    CHECK(ctsafe::less_than(a.data(), b.data(), 0) == 0x00);
    CHECK(ctsafe::is_zero(a.data(), 0));
    CHECK(ctsafe::equals(ctsafe::byte_view(a.data(), 0), ctsafe::byte_view(b.data(), 0)));

    const auto a_before = a;
    const auto b_before = b;
    ctsafe::copy_if(0xFF, a.data(), b.data(), 0);
    ctsafe::swap_if(0xFF, a.data(), b.data(), 0);
    CHECK(ctsafe::equals(a, a_before));
    CHECK(ctsafe::equals(b, b_before));

    // A null pointer with a zero length is not a dereference on any row.
    ctsafe::erase(nullptr, 0);
    ctsafe::copy_if(0xFF, nullptr, nullptr, 0);
    ctsafe::swap_if(0xFF, nullptr, nullptr, 0);
    CHECK(ctsafe::equals_mask(nullptr, nullptr, 0) == 0xFF);
}

// These are magnitudes, not signed numbers: the top bit of the leading byte is
// value. A comparison that let a byte be read as signed would answer the first
// of these backwards.
void less_than_reads_the_top_byte_as_a_magnitude_not_a_sign() {
    const std::uint8_t low[1] = {0x7F};
    const std::uint8_t high[1] = {0x80};
    CHECK(ctsafe::less_than(low, high, 1) == 0xFF);
    CHECK(ctsafe::less_than(high, low, 1) == 0x00);

    const std::uint8_t above[4] = {0x80, 0x00, 0x00, 0x00};
    const std::uint8_t below[4] = {0x7F, 0xFF, 0xFF, 0xFF};
    CHECK(ctsafe::less_than(below, above, 4) == 0xFF);
    CHECK(ctsafe::less_than(above, below, 4) == 0x00);

    // The borrow out of the top byte is the answer, and there is nothing above
    // it for a borrow to escape into.
    const std::uint8_t zero[4] = {0x00, 0x00, 0x00, 0x00};
    const std::uint8_t top[4] = {0xFF, 0xFF, 0xFF, 0xFF};
    CHECK(ctsafe::less_than(zero, top, 4) == 0xFF);
    CHECK(ctsafe::less_than(top, zero, 4) == 0x00);
    CHECK(ctsafe::less_than(top, top, 4) == 0x00);
}

// One differing byte at each position of a width that is neither a word nor a
// vector multiple: the difference has to outrank everything below it and be
// outranked by nothing above it.
void less_than_answers_from_a_difference_at_any_single_position() {
    constexpr std::size_t width = 17;
    std::array<std::uint8_t, width> base{};
    base.fill(0x80);

    int wrong = 0;
    for (std::size_t i = 0; i < width; ++i) {
        auto larger = base;
        larger[i] = 0x81;
        auto smaller = base;
        smaller[i] = 0x7F;

        if (ctsafe::less_than(base.data(), larger.data(), width) != 0xFF) ++wrong;
        if (ctsafe::less_than(larger.data(), base.data(), width) != 0x00) ++wrong;
        if (ctsafe::less_than(smaller.data(), base.data(), width) != 0xFF) ++wrong;
        if (ctsafe::less_than(base.data(), smaller.data(), width) != 0x00) ++wrong;
        if (ctsafe::equals_mask(base.data(), larger.data(), width) != 0x00) ++wrong;
    }
    CHECK(wrong == 0);
}

// The erase has to reach the whole length and stop there: a routine that
// rounded a width up would clear a byte that belongs to something else.
void erase_clears_the_width_it_was_given_and_no_more() {
    std::array<std::uint8_t, 24> buffer{};

    int wrong = 0;
    for (std::size_t width = 0; width <= 17; ++width) {
        buffer.fill(0x5A);
        ctsafe::erase(buffer.data(), width);
        for (std::size_t i = 0; i < buffer.size(); ++i) {
            if (buffer[i] != (i < width ? 0x00 : 0x5A)) ++wrong;
        }
    }
    CHECK(wrong == 0);

    std::array<std::uint8_t, 16> key{};
    key.fill(0x11);
    ctsafe::erase_object(key);  // the size comes from the type, not the call site
    CHECK(ctsafe::is_zero(key.data(), key.size()));
}

void is_zero_stops_at_the_length() {
    std::array<std::uint8_t, 8> buffer{};
    buffer[4] = 0x01;

    CHECK(ctsafe::is_zero(buffer.data(), 4));
    CHECK(!ctsafe::is_zero(buffer.data(), 5));
    CHECK(!ctsafe::is_zero(buffer.data(), buffer.size()));
    CHECK(ctsafe::is_zero(buffer.data() + 5, 3));
}

// Spelling the self-assignment at the call site is a warning this build turns
// into an error, so the move goes through a function that cannot tell the two
// references apart — which is also how it reaches the library in real code.
void move_assign(ctsafe::secret_span& into, ctsafe::secret_span& from) noexcept {
    into = std::move(from);
}

// Moving a span onto itself must not erase what it still names: the guard would
// otherwise clear the buffer and then go on claiming the duty for it.
void moving_a_secret_span_onto_itself_keeps_the_bytes() {
    std::array<std::uint8_t, 8> key{};
    key.fill(0x5A);
    {
        ctsafe::secret_span secret(key);
        move_assign(secret, secret);
        CHECK(!ctsafe::is_zero(key.data(), key.size()));
        CHECK(secret.size() == key.size());
        CHECK(secret.data() == key.data());
    }
    CHECK(ctsafe::is_zero(key.data(), key.size()));
}

// Released is the same state an empty span is in, so everything that is
// harmless on an empty one is harmless here: releasing again, erasing, being
// moved from, and being destroyed.
void a_released_secret_span_is_an_empty_one() {
    std::array<std::uint8_t, 8> key{};
    key.fill(0x11);
    {
        ctsafe::secret_span secret(key);
        secret.release();
        secret.release();
        secret.erase_now();
        CHECK(secret.empty());
        CHECK(secret.data() == nullptr);

        ctsafe::secret_span taken(std::move(secret));
        CHECK(taken.empty());
    }
    CHECK(!ctsafe::is_zero(key.data(), key.size()));
    ctsafe::erase(key.data(), key.size());
}

// The guard names bytes rather than owning a buffer, so it can name part of
// one, and the bytes on either side are not its to clear.
void a_secret_span_can_name_part_of_a_buffer() {
    std::array<std::uint8_t, 16> buffer{};
    buffer.fill(0x5A);
    {
        ctsafe::secret_span secret(buffer.data() + 4, 8);
        CHECK(secret.size() == 8);
        secret.erase_now();
        secret.erase_now();  // erasing an already-zero buffer costs the same
    }

    int wrong = 0;
    for (std::size_t i = 0; i < buffer.size(); ++i) {
        const std::uint8_t expected = (i >= 4 && i < 12) ? 0x00 : 0x5A;
        if (buffer[i] != expected) ++wrong;
    }
    CHECK(wrong == 0);
}

void a_secret_span_erases_a_vector_in_place() {
    std::vector<std::uint8_t> key(32, 0x5A);
    {
        ctsafe::secret_span secret(key);
        CHECK(secret.size() == key.size());
    }
    CHECK(ctsafe::is_zero(key.data(), key.size()));

    std::vector<std::uint8_t> nothing;
    {
        ctsafe::secret_span secret(nothing);
        CHECK(secret.empty());
    }
}

// A secret has to be erasable in place, so the shapes that cannot be written
// are not spans of one. The constructors are explicit as well, which is what
// keeps a buffer handed to a function from being wrapped into a temporary that
// erases it at the end of the statement that passed it.
void a_secret_span_takes_only_writable_bytes() {
    CHECK((std::is_constructible<ctsafe::secret_span, std::array<std::uint8_t, 4>&>::value));
    CHECK((std::is_constructible<ctsafe::secret_span, std::vector<std::uint8_t>&>::value));
    CHECK((std::is_constructible<ctsafe::secret_span, std::uint8_t (&)[4]>::value));

    CHECK((!std::is_constructible<ctsafe::secret_span,
                                  const std::array<std::uint8_t, 4>&>::value));
    CHECK((!std::is_constructible<ctsafe::secret_span, const std::vector<std::uint8_t>&>::value));
    CHECK((!std::is_constructible<ctsafe::secret_span, const std::uint8_t (&)[4]>::value));
    CHECK((!std::is_constructible<ctsafe::secret_span, std::array<std::uint16_t, 4>&>::value));

    CHECK((!std::is_convertible<std::array<std::uint8_t, 4>&, ctsafe::secret_span>::value));
    CHECK((!std::is_convertible<std::vector<std::uint8_t>&, ctsafe::secret_span>::value));

    // byte_view is the other way round on purpose: reading borrows nothing and
    // converts from whatever the caller already holds.
    CHECK((std::is_convertible<const std::array<std::uint8_t, 4>&, ctsafe::byte_view>::value));
}

// The comparison a guard is for still answers on the lengths first, so a tag of
// the wrong size is rejected rather than compared against a prefix.
void a_secret_span_of_the_wrong_length_is_not_equal() {
    std::array<std::uint8_t, 16> tag{};
    tag.fill(0xA5);
    std::array<std::uint8_t, 15> shorter{};
    shorter.fill(0xA5);
    auto same = tag;

    ctsafe::secret_span secret(tag);
    CHECK(!ctsafe::equals(secret, shorter));
    CHECK(ctsafe::equals_mask(secret, shorter) == 0x00);
    CHECK(ctsafe::equals(secret, same));
    CHECK(ctsafe::equals_mask(secret, same) == 0xFF);
}

}  // namespace

int main() {
    a_partial_mask_mixes_the_two_sides_bit_by_bit();
    swap_if_touches_exactly_the_bytes_it_was_given();
    swap_if_exchanges_two_halves_of_one_buffer();
    a_masked_copy_onto_itself_changes_nothing();
    zero_length_is_answered_before_a_byte_is_read();
    less_than_reads_the_top_byte_as_a_magnitude_not_a_sign();
    less_than_answers_from_a_difference_at_any_single_position();
    erase_clears_the_width_it_was_given_and_no_more();
    is_zero_stops_at_the_length();
    moving_a_secret_span_onto_itself_keeps_the_bytes();
    a_released_secret_span_is_an_empty_one();
    a_secret_span_can_name_part_of_a_buffer();
    a_secret_span_erases_a_vector_in_place();
    a_secret_span_takes_only_writable_bytes();
    a_secret_span_of_the_wrong_length_is_not_equal();
    return harness::report("ctsafe edges");
}
