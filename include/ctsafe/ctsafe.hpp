// ctsafe — comparisons that do not leak through timing, and erasure the
// optimizer is not allowed to delete.
//
// Two bugs, both older than most of the code that still contains them:
//
//   memcmp(mac, expected, 16) == 0
//     memcmp returns as soon as two bytes differ. An attacker who can time the
//     call learns how many leading bytes they guessed right, and recovers the
//     tag one byte at a time. (CWE-208.)
//
//   memset(key, 0, sizeof key);   // at the end of a function
//     The compiler can see the buffer is dead afterwards and delete the store
//     entirely, leaving the key in memory for a core dump or a later
//     allocation to find. (CWE-14.)
//
// Neither needs a clever fix. They need a fix that the compiler is not
// permitted to undo, which is what this header is.
//
// Header-only, C++17, no exceptions; nothing here allocates except
// secret_buffer, which owns the bytes it erases.
#ifndef CTSAFE_CTSAFE_HPP
#define CTSAFE_CTSAFE_HPP

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <new>
#include <type_traits>
#include <utility>

// Which barrier is available. GCC and Clang accept an empty asm block with a
// memory clobber; MSVC has an intrinsic that constrains the optimizer the same
// way. A compiler with neither is handled, and says so.
//
// CTSAFE_PORTABLE declines both, and the platform erase routine below with
// them: it forces the bottom row of every table, so the weakest build this
// header can produce is one a machine with the strong rows can still compile
// and run.
#if defined(CTSAFE_PORTABLE)
// No barrier, by choice rather than by platform: detail::hide falls back to a
// volatile round-trip and detail::keep to nothing.
#elif defined(__GNUC__) || defined(__clang__)
#define CTSAFE_BARRIER_ASM 1
#elif defined(_MSC_VER)
#define CTSAFE_BARRIER_MSVC 1
#include <intrin.h>
#endif

// Which routine erase() calls. Where the platform ships a function for this,
// that function carries the promise not to be optimized away, and using it is
// better than arguing with the optimizer from portable code. The last branch is
// the fallback, and it is named in erase_backend_name() rather than assumed.
//
// Defining CTSAFE_NO_WINDOWS_H keeps <windows.h> out of the translation unit at
// the cost of taking the fallback there; CTSAFE_PORTABLE takes it everywhere.
#if defined(CTSAFE_PORTABLE)
#define CTSAFE_ERASE_VOLATILE 1
#elif defined(_WIN32) && !defined(CTSAFE_NO_WINDOWS_H)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#define CTSAFE_ERASE_SECUREZEROMEMORY 1
#elif defined(__OpenBSD__) || defined(__FreeBSD__) || \
    (defined(__GLIBC__) && (__GLIBC__ > 2 || (__GLIBC__ == 2 && __GLIBC_MINOR__ >= 25)))
#define CTSAFE_ERASE_EXPLICIT_BZERO 1
#elif defined(__STDC_LIB_EXT1__)
#define CTSAFE_ERASE_MEMSET_S 1
#else
#define CTSAFE_ERASE_VOLATILE 1
#endif

namespace ctsafe {

/// A byte-wide mask: 0xFF for true, 0x00 for false. Masks are how a branch is
/// avoided — you compute both answers and select one arithmetically.
using mask = std::uint8_t;

namespace detail {

/// Stop the optimizer from reasoning about a value across this point.
///
/// The empty asm block is opaque to the compiler: it must assume the memory is
/// read, so it cannot prove a preceding store is dead. This is the same
/// mechanism the benchmark libraries use to keep a result alive.
inline void keep(const volatile void* p) noexcept {
#if defined(CTSAFE_BARRIER_ASM)
    asm volatile("" : : "r"(p) : "memory");
#elif defined(CTSAFE_BARRIER_MSVC)
    (void)p;
    _ReadWriteBarrier();
#else
    // Neither an asm block nor an intrinsic. The volatile accesses stand on
    // their own, which is weaker but not nothing, and the fallback is
    // deliberate rather than accidental.
    (void)p;
#endif
}

/// The same mask back, as a value the compiler can no longer reason about.
///
/// Without this a compiler that can see where the mask came from is free to
/// rewrite `out[i] = (a[i] & m) | (b[i] & ~m)` as a branch around a copy, which
/// is the leak the mask existed to remove. Where there is no asm block to
/// launder the value through, it travels through a `volatile` object instead:
/// the store and the load both have to happen, and what comes back is a value
/// no implementation is allowed to assume it knows. So the mask is opaque on
/// every row of the table, including the one with no barrier at all.
inline mask hide(mask m) noexcept {
#if defined(CTSAFE_BARRIER_ASM)
    asm volatile("" : "+r"(m));
    return m;
#else
    volatile mask opaque = m;
    return opaque;
#endif
}

/// Recognises the shapes a caller already holds — std::array, std::vector,
/// std::string, std::string_view, and std::span on C++20 — by the two members
/// they all provide. Byte-sized elements only, so a wider element type cannot
/// quietly turn into a byte count that is too small.
template <typename, typename = void>
struct is_byte_range : std::false_type {};

template <typename T>
struct is_byte_range<T, std::void_t<decltype(std::declval<const T&>().size()),
                                   std::enable_if_t<sizeof(*std::declval<const T&>().data()) == 1>>>
    : std::true_type {};

/// The same shapes, but writable: a secret has to be erasable in place, so a
/// range whose data() hands back a const pointer is not one of them.
template <typename, typename = void>
struct is_mutable_byte_range : std::false_type {};

template <typename T>
struct is_mutable_byte_range<
    T, std::void_t<decltype(std::declval<T&>().size()),
                   std::enable_if_t<sizeof(*std::declval<T&>().data()) == 1>,
                   std::enable_if_t<!std::is_const<std::remove_reference_t<
                       decltype(*std::declval<T&>().data())>>::value>>> : std::true_type {};

}  // namespace detail

/// 0xFF when a == b, 0x00 otherwise. No branch on the values.
[[nodiscard]] inline mask eq(std::uint8_t a, std::uint8_t b) noexcept {
    // x is zero exactly when the bytes match; the shift spreads the sign of
    // (x - 1) across the whole byte without comparing anything.
    std::uint8_t x = static_cast<std::uint8_t>(a ^ b);
    return static_cast<mask>((static_cast<std::uint16_t>(x) - 1u) >> 8);
}

/// Select a when m is 0xFF and b when m is 0x00, without branching.
[[nodiscard]] inline std::uint8_t select(mask m, std::uint8_t a, std::uint8_t b) noexcept {
    return static_cast<std::uint8_t>((a & m) | (b & static_cast<std::uint8_t>(~m)));
}

/// The bridge from a bool the caller already has to a mask: 0xFF for true,
/// 0x00 for false, by arithmetic rather than by a test.
[[nodiscard]] inline mask mask_from_bool(bool condition) noexcept {
    return static_cast<mask>(0u - static_cast<unsigned>(condition));
}

/// Write on_true into destination when m is 0xFF, and on_false when m is 0x00.
///
/// All three buffers must hold at least `length` bytes, and every one of those
/// bytes is read and written whichever way the mask goes. The destination may
/// be exactly one of the inputs; it may not partially overlap either.
inline void select(mask m, void* destination, const void* on_true, const void* on_false,
                   std::size_t length) noexcept {
    auto* out = static_cast<std::uint8_t*>(destination);
    const auto* a = static_cast<const std::uint8_t*>(on_true);
    const auto* b = static_cast<const std::uint8_t*>(on_false);

    const mask opaque = detail::hide(m);
    for (std::size_t i = 0; i < length; ++i) out[i] = select(opaque, a[i], b[i]);
    detail::keep(destination);
}

/// Copy source over destination when m is 0xFF, and leave destination as it was
/// when m is 0x00 — in both cases by reading and rewriting every byte, so the
/// stores happen either way and only their values differ.
inline void copy_if(mask m, void* destination, const void* source, std::size_t length) noexcept {
    select(m, destination, source, destination, length);
}

/// Exchange the two buffers when m is 0xFF, and rewrite both unchanged when it
/// is 0x00 — the step a ladder takes once per bit of a secret exponent.
///
/// Both buffers must hold at least `length` bytes, and every one of those bytes
/// is read and written whichever way the mask goes: the difference between two
/// bytes is masked before it is folded back into both of them, so an exchange
/// and a non-exchange are the same loads and the same stores, and only the
/// values stored differ. Passing one buffer as both sides exchanges nothing,
/// which is the only overlap allowed: two buffers that partially overlap would
/// read bytes the loop has already rewritten.
inline void swap_if(mask m, void* left, void* right, std::size_t length) noexcept {
    auto* a = static_cast<std::uint8_t*>(left);
    auto* b = static_cast<std::uint8_t*>(right);

    const mask opaque = detail::hide(m);
    for (std::size_t i = 0; i < length; ++i) {
        const std::uint8_t exchange = static_cast<std::uint8_t>((a[i] ^ b[i]) & opaque);
        a[i] = static_cast<std::uint8_t>(a[i] ^ exchange);
        b[i] = static_cast<std::uint8_t>(b[i] ^ exchange);
    }
    detail::keep(left);
    detail::keep(right);
}

/// A non-owning span of bytes: a pointer and a length that travel together.
///
/// It converts from whatever the caller already has, so the length is read off
/// the buffer rather than retyped at the call site — the mistake that turns a
/// tag comparison into an overread.
class byte_view {
public:
    byte_view() noexcept = default;

    byte_view(const void* data, std::size_t size) noexcept
        : data_(static_cast<const std::uint8_t*>(data)), size_(size) {}

    template <typename T, std::size_t N, typename = std::enable_if_t<sizeof(T) == 1>>
    byte_view(const T (&array)[N]) noexcept
        : data_(reinterpret_cast<const std::uint8_t*>(array)), size_(N) {}

    template <typename Range, typename = std::enable_if_t<detail::is_byte_range<Range>::value>>
    byte_view(const Range& range) noexcept
        : data_(reinterpret_cast<const std::uint8_t*>(range.data())), size_(range.size()) {}

    [[nodiscard]] constexpr const std::uint8_t* data() const noexcept { return data_; }
    [[nodiscard]] constexpr std::size_t size() const noexcept { return size_; }

private:
    const std::uint8_t* data_ = nullptr;
    std::size_t size_ = 0;
};

/// 0xFF when the two buffers are equal and 0x00 when they are not: the answer
/// as a mask, so a caller staying branch-free is not handed a bool and left to
/// turn it back into one.
///
/// Both buffers must hold at least `length` bytes; nothing here can check that,
/// which is why the span overload below exists. Every byte is read before
/// anything is decided, and the accumulated difference passes through the
/// barrier before arithmetic turns it into the mask.
[[nodiscard]] inline mask equals_mask(const void* left, const void* right,
                                      std::size_t length) noexcept {
    const auto* a = static_cast<const std::uint8_t*>(left);
    const auto* b = static_cast<const std::uint8_t*>(right);

    std::uint8_t difference = 0;
    for (std::size_t i = 0; i < length; ++i) {
        difference = static_cast<std::uint8_t>(difference | (a[i] ^ b[i]));
    }
    detail::keep(&difference);
    // Zero spreads to 0xFF and anything else to 0x00 — eq()'s arithmetic, over
    // the accumulator instead of over a single byte.
    return static_cast<mask>((static_cast<std::uint16_t>(difference) - 1u) >> 8);
}

/// The same mask over two spans, which carry their own lengths. A size mismatch
/// answers 0x00 before a byte is read, for the reason equals() answers false.
[[nodiscard]] inline mask equals_mask(byte_view left, byte_view right) noexcept {
    if (left.size() != right.size()) return 0x00;
    return equals_mask(left.data(), right.data(), left.size());
}

/// 0xFF when left is numerically below right and 0x00 otherwise, over two
/// equal-width big-endian magnitudes.
///
/// The bytes are subtracted least significant first and the borrow is carried
/// from each byte into the next, so the borrow out of the top byte is the
/// answer. The chain runs its full length whatever the values are: a difference
/// in the last byte costs what a difference in the first one costs, which is
/// the property a lexicographic compare does not have. The borrow passes
/// through the barrier before it becomes a mask.
///
/// Equal width is the caller's, and there is no span overload for that reason:
/// these are magnitudes rather than strings, so two different widths is a
/// question about the widths, and an overload answering it would have to invent
/// which side was padded.
[[nodiscard]] inline mask less_than(const void* left, const void* right,
                                    std::size_t length) noexcept {
    const auto* a = static_cast<const std::uint8_t*>(left);
    const auto* b = static_cast<const std::uint8_t*>(right);

    std::uint16_t borrow = 0;
    for (std::size_t i = length; i-- > 0;) {
        const std::uint16_t difference = static_cast<std::uint16_t>(
            static_cast<unsigned>(a[i]) - static_cast<unsigned>(b[i]) - borrow);
        // The subtraction went below zero exactly when the top half of the
        // 16-bit result is set, and that is what the next byte up owes.
        borrow = static_cast<std::uint16_t>((difference >> 8) & 1u);
    }
    detail::keep(&borrow);
    return static_cast<mask>(0u - static_cast<unsigned>(borrow));
}

/// Compare two buffers of the same length in time that does not depend on
/// where — or whether — they differ.
///
/// equals_mask with the test moved to the one place a bool is wanted. Both
/// buffers must hold at least `length` bytes; nothing here can check that,
/// which is why the span overload below exists.
[[nodiscard]] inline bool equals(const void* left, const void* right, std::size_t length) noexcept {
    return equals_mask(left, right, length) != 0;
}

/// The same comparison over two spans, which carry their own lengths.
///
/// A size mismatch answers false before a byte is read. The length is not
/// secret: buffers of different sizes are a structural error, not a guess to
/// protect, and reading the shorter one past its end would be worse than the
/// leak being avoided.
[[nodiscard]] inline bool equals(byte_view left, byte_view right) noexcept {
    if (left.size() != right.size()) return false;
    return equals(left.data(), right.data(), left.size());
}

/// True when every byte is zero, in constant time.
[[nodiscard]] inline bool is_zero(const void* data, std::size_t length) noexcept {
    const auto* bytes = static_cast<const std::uint8_t*>(data);
    std::uint8_t any = 0;
    for (std::size_t i = 0; i < length; ++i) any = static_cast<std::uint8_t>(any | bytes[i]);
    detail::keep(&any);
    return any == 0;
}

/// The same answer over a span, which carries its own length — the reason
/// byte_view exists, applied to the one reading routine that still made the
/// caller retype the count, so a check that a key was cleared cannot end up
/// covering only its head. A span of no bytes is zero: there is no byte in it
/// that is not.
[[nodiscard]] inline bool is_zero(byte_view bytes) noexcept {
    return is_zero(bytes.data(), bytes.size());
}

/// Which routine erase() ends up calling in this build.
enum class erase_backend {
    secure_zero_memory,  ///< Windows, via SecureZeroMemory.
    explicit_bzero,      ///< glibc >= 2.25, OpenBSD, FreeBSD.
    memset_s,            ///< C11 Annex K, where the implementation offers it.
    volatile_stores,     ///< The portable fallback: volatile stores plus a barrier.
};

/// The backend this build selected. Reported rather than guessed, because the
/// strength of the guarantee differs between the rows.
[[nodiscard]] constexpr erase_backend erase_backend_used() noexcept {
#if defined(CTSAFE_ERASE_SECUREZEROMEMORY)
    return erase_backend::secure_zero_memory;
#elif defined(CTSAFE_ERASE_EXPLICIT_BZERO)
    return erase_backend::explicit_bzero;
#elif defined(CTSAFE_ERASE_MEMSET_S)
    return erase_backend::memset_s;
#else
    return erase_backend::volatile_stores;
#endif
}

/// The same answer as a printable name, so a program can log what it got.
[[nodiscard]] constexpr const char* erase_backend_name() noexcept {
#if defined(CTSAFE_ERASE_SECUREZEROMEMORY)
    return "SecureZeroMemory";
#elif defined(CTSAFE_ERASE_EXPLICIT_BZERO)
    return "explicit_bzero";
#elif defined(CTSAFE_ERASE_MEMSET_S)
    return "memset_s";
#elif defined(CTSAFE_BARRIER_ASM) || defined(CTSAFE_BARRIER_MSVC)
    return "volatile stores + compiler barrier";
#elif defined(CTSAFE_PORTABLE)
    return "volatile stores, no barrier (CTSAFE_PORTABLE)";
#else
    return "volatile stores (no barrier available)";
#endif
}

/// Overwrite a buffer with zeroes in a way the compiler may not remove.
///
/// Where the platform ships a routine whose whole purpose is to survive
/// dead-store elimination, that routine is called. Where it does not, the
/// stores go through a `volatile` pointer, which a conforming implementation
/// must emit. Either way a barrier follows, so the buffer cannot be treated as
/// dead across the call.
inline void erase(void* data, std::size_t length) noexcept {
    if (length == 0) return;
#if defined(CTSAFE_ERASE_SECUREZEROMEMORY)
    SecureZeroMemory(data, length);
#elif defined(CTSAFE_ERASE_EXPLICIT_BZERO)
    ::explicit_bzero(data, length);
#elif defined(CTSAFE_ERASE_MEMSET_S)
    (void)::memset_s(data, length, 0, length);
#else
    auto* bytes = static_cast<volatile std::uint8_t*>(data);
    for (std::size_t i = 0; i < length; ++i) bytes[i] = 0;
#endif
    detail::keep(data);
}

/// Erase every byte of a buffer the caller already holds — std::array,
/// std::vector, std::string, std::span on C++20 — with the length read off the
/// buffer rather than retyped at the call site, which is the mistake that
/// leaves the tail of a key behind. The same reason byte_view exists for the
/// comparison, on the side that writes.
///
/// Read-only shapes are not accepted: a secret has to be erasable in place, and
/// a range whose data() hands back a const pointer is not one.
template <typename Range, typename = std::enable_if_t<detail::is_mutable_byte_range<Range>::value>>
inline void erase(Range& range) noexcept {
    erase(range.data(), range.size());
}

/// The same for a C array, whose length its type already carries.
template <typename T, std::size_t N,
          typename = std::enable_if_t<sizeof(T) == 1 && !std::is_const<T>::value>>
inline void erase(T (&array)[N]) noexcept {
    erase(array, N);
}

/// Erase an object by type, so the size cannot be got wrong.
///
/// The bytes cleared are the object's own, which is the whole secret only for a
/// type whose bytes are all there is to it. Clearing a std::vector would zero
/// the pointer to the secret rather than the secret, and leave the allocation
/// behind still holding it — so a type that keeps something elsewhere is
/// refused here, and the range overload of erase() is what clears the bytes
/// such a type owns.
template <typename T>
inline void erase_object(T& object) noexcept {
    static_assert(std::is_trivially_copyable<T>::value,
                  "erase_object clears the object's own bytes; a type with a vtable, a handle or "
                  "an owning pointer would be left corrupt rather than cleared - erase the bytes "
                  "it owns instead");
    erase(&object, sizeof(T));
}

/// A non-owning span over bytes that are a secret, erased when it leaves scope.
///
/// Three things happen to secrets by accident: they get compared with an
/// operator that returns early, they get printed, and they get left in memory
/// at the end of a function. The first two are deleted here, so they are build
/// errors rather than findings; the third is answered in the destructor.
///
/// It is a guard, not a container. The buffer belongs to whoever declared it,
/// and the erase happens when the guard dies, not when the buffer does. The
/// constructors are explicit for that reason: a buffer handed to a function
/// must not be wrapped into a temporary that erases it at the end of the
/// statement that passed it.
///
/// Comparison is still available, spelled as what it is: the span converts to
/// byte_view, so `equals(secret, presented)` reads every byte.
class secret_span {
public:
    secret_span() noexcept = default;

    secret_span(void* data, std::size_t size) noexcept
        : data_(static_cast<std::uint8_t*>(data)), size_(size) {}

    template <typename T, std::size_t N,
              typename = std::enable_if_t<sizeof(T) == 1 && !std::is_const<T>::value>>
    explicit secret_span(T (&array)[N]) noexcept
        : data_(reinterpret_cast<std::uint8_t*>(array)), size_(N) {}

    template <typename Range,
              typename = std::enable_if_t<detail::is_mutable_byte_range<Range>::value>>
    explicit secret_span(Range& range) noexcept
        : data_(reinterpret_cast<std::uint8_t*>(range.data())), size_(range.size()) {}

    secret_span(const secret_span&) = delete;
    secret_span& operator=(const secret_span&) = delete;

    secret_span(secret_span&& other) noexcept : data_(other.data_), size_(other.size_) {
        other.release();
    }

    secret_span& operator=(secret_span&& other) noexcept {
        if (this != &other) {
            erase_now();
            data_ = other.data_;
            size_ = other.size_;
            other.release();
        }
        return *this;
    }

    ~secret_span() { erase_now(); }

    [[nodiscard]] std::uint8_t* data() noexcept { return data_; }
    [[nodiscard]] const std::uint8_t* data() const noexcept { return data_; }
    [[nodiscard]] std::size_t size() const noexcept { return size_; }
    [[nodiscard]] bool empty() const noexcept { return size_ == 0; }

    /// Erase the bytes now rather than at scope exit. The span keeps naming
    /// them, so the destructor will zero an already-zero buffer, which costs
    /// the same and promises no less.
    void erase_now() noexcept { erase(data_, size_); }

    /// Give the erase back to the caller: the bytes are left exactly as they
    /// are and this span stops naming them.
    void release() noexcept {
        data_ = nullptr;
        size_ = 0;
    }

    /// Deleted, not missing. `==` on secrets is memcmp underneath, which
    /// returns on the first differing byte; ctsafe::equals is the comparison
    /// that reads all of them.
    friend bool operator==(const secret_span&, const secret_span&) = delete;
    friend bool operator!=(const secret_span&, const secret_span&) = delete;

    /// Deleted for every stream type, so a secret cannot reach a log, a trace
    /// line or a debug print by being written out.
    template <typename Stream>
    friend Stream& operator<<(Stream&, const secret_span&) = delete;

private:
    std::uint8_t* data_ = nullptr;
    std::size_t size_ = 0;
};

/// Bytes that are a secret and are this object's own: allocated zeroed, erased
/// before the memory goes back to the allocator.
///
/// secret_span borrows bytes someone else declared; this owns them, which is
/// the case a std::vector of key material gets wrong twice. A vector hands its
/// block back on destruction exactly as the secret left it, and a vector that
/// grows copies the secret into a new block and frees the old one unerased. So
/// this allocates once, at a fixed size, and does not grow: there is no moment
/// where a copy of the secret sits in a block nobody names any more.
///
/// Move-only, because a copy of a secret is a second secret to erase, and no
/// accessor hands the allocation out: the erase can be taken over by another
/// buffer, not released to a caller.
///
/// Nothing in this header throws, so an allocation that fails leaves the buffer
/// empty rather than raising, and empty() is how a caller finds out.
class secret_buffer {
public:
    secret_buffer() noexcept = default;

    explicit secret_buffer(std::size_t size) noexcept {
        if (size == 0) return;
        std::uint8_t* bytes = new (std::nothrow) std::uint8_t[size]();
        if (bytes == nullptr) return;
        data_ = bytes;
        size_ = size;
    }

    secret_buffer(const secret_buffer&) = delete;
    secret_buffer& operator=(const secret_buffer&) = delete;

    secret_buffer(secret_buffer&& other) noexcept : data_(other.data_), size_(other.size_) {
        other.data_ = nullptr;
        other.size_ = 0;
    }

    secret_buffer& operator=(secret_buffer&& other) noexcept {
        if (this != &other) {
            reset();
            data_ = other.data_;
            size_ = other.size_;
            other.data_ = nullptr;
            other.size_ = 0;
        }
        return *this;
    }

    ~secret_buffer() { reset(); }

    [[nodiscard]] std::uint8_t* data() noexcept { return data_; }
    [[nodiscard]] const std::uint8_t* data() const noexcept { return data_; }
    [[nodiscard]] std::size_t size() const noexcept { return size_; }
    [[nodiscard]] bool empty() const noexcept { return size_ == 0; }

    /// Clear the bytes and keep the allocation, for a buffer about to hold a
    /// different secret: reusing the block is how the old one avoids being
    /// copied into a second.
    void erase_now() noexcept { erase(data_, size_); }

    /// Clear the bytes and give the memory back. The destructor is this call,
    /// so both ways out of a buffer pass through the same erase.
    void reset() noexcept {
        erase(data_, size_);
        delete[] data_;
        data_ = nullptr;
        size_ = 0;
    }

    /// Deleted for the reason they are on secret_span: `==` is memcmp
    /// underneath, and the buffer converts to byte_view so ctsafe::equals can
    /// read every byte instead.
    friend bool operator==(const secret_buffer&, const secret_buffer&) = delete;
    friend bool operator!=(const secret_buffer&, const secret_buffer&) = delete;

    template <typename Stream>
    friend Stream& operator<<(Stream&, const secret_buffer&) = delete;

private:
    std::uint8_t* data_ = nullptr;
    std::size_t size_ = 0;
};

}  // namespace ctsafe

#endif  // CTSAFE_CTSAFE_HPP
