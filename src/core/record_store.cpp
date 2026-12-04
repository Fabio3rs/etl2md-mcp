#include "etl2md/record_store.hpp"

#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>

#include <random>
#else
#include <fcntl.h>
#include <sys/mman.h>
#include <unistd.h>

#include <cstdlib>
#endif

#include <filesystem>
#include <stdexcept>

namespace etl2md {

struct DiskBuffer::Impl {
    std::size_t capacity{};
    std::size_t size{};
    std::byte *data{};

#ifdef _WIN32
    HANDLE file{INVALID_HANDLE_VALUE};
    HANDLE section{};

    bool open() {
        const auto temp = std::filesystem::temp_directory_path();
        std::random_device random;
        for (int attempt = 0; attempt < 8; ++attempt) {
            const auto name =
                temp / ("etl2md-spill-" + std::to_string(random()));
            file = CreateFileW(
                name.c_str(), GENERIC_READ | GENERIC_WRITE, 0, nullptr,
                CREATE_NEW,
                FILE_ATTRIBUTE_TEMPORARY | FILE_FLAG_DELETE_ON_CLOSE, nullptr);
            if (file != INVALID_HANDLE_VALUE) {
                return true;
            }
            if (GetLastError() != ERROR_FILE_EXISTS) {
                return false;
            }
        }
        return false;
    }
    void unmap() {
        if (data) {
            UnmapViewOfFile(data);
            data = nullptr;
        }
        if (section) {
            CloseHandle(section);
            section = nullptr;
        }
        capacity = 0;
    }
    ~Impl() {
        unmap();
        if (file != INVALID_HANDLE_VALUE) {
            CloseHandle(file);
        }
    }
#else
    int file{-1};

    bool open() {
        auto name =
            (std::filesystem::temp_directory_path() / "etl2md-spill-XXXXXX")
                .string();
        file = mkstemp(name.data());
        if (file == -1) {
            return false;
        }
        const auto unlinked = unlink(name.c_str()) == 0;
        return unlinked && fcntl(file, F_SETFD, FD_CLOEXEC) != -1;
    }

    ~Impl() {
        if (data) {
            munmap(data, capacity);
        }
        if (file != -1) {
            close(file);
        }
    }
#endif
};

DiskBuffer::DiskBuffer() = default;
DiskBuffer::~DiskBuffer() = default;
DiskBuffer::DiskBuffer(DiskBuffer &&) noexcept = default;
DiskBuffer &DiskBuffer::operator=(DiskBuffer &&) noexcept = default;

std::byte *DiskBuffer::data() const {
    return mapping_ ? mapping_->data : nullptr;
}
std::size_t DiskBuffer::capacity() const {
    return mapping_ ? mapping_->capacity : 0;
}
std::size_t DiskBuffer::size() const { return mapping_ ? mapping_->size : 0; }
void DiskBuffer::set_size(std::size_t bytes) {
    if (mapping_) {
        mapping_->size = bytes;
    }
}

void DiskBuffer::reserve(std::size_t bytes) {
    if (bytes <= capacity()) {
        return;
    }
    if (bytes > disk_event_bytes) {
        throw std::length_error("BUDGET_EXCEEDED: mapped record limit");
    }
    if (!mapping_) {
        auto mapping = std::make_unique<Impl>();
        if (!mapping->open()) {
            throw std::runtime_error(
                "SPILL_IO: could not create temporary event storage");
        }
        mapping_ = std::move(mapping);
    }
    auto &mapping = *mapping_;
#ifdef _WIN32
    mapping.unmap();
    mapping.section = CreateFileMappingW(mapping.file, nullptr, PAGE_READWRITE,
                                         0, static_cast<DWORD>(bytes), nullptr);
    if (mapping.section) {
        mapping.data = static_cast<std::byte *>(
            MapViewOfFile(mapping.section, FILE_MAP_WRITE, 0, 0, bytes));
    }
    if (!mapping.data) {
        throw std::runtime_error(
            "SPILL_IO: could not map temporary event storage");
    }
#else
#ifdef __linux__
    // Reserve the newly mapped region against disk quotas before writing it.
    if (posix_fallocate(mapping.file, static_cast<off_t>(mapping.capacity),
                        static_cast<off_t>(bytes - mapping.capacity)) != 0) {
#else
    if (ftruncate(mapping.file, static_cast<off_t>(bytes)) != 0) {
#endif
        throw std::runtime_error(
            "SPILL_IO: could not grow temporary event storage");
    }
    auto *const next = mmap(nullptr, bytes, PROT_READ | PROT_WRITE, MAP_SHARED,
                            mapping.file, 0);
    if (next == MAP_FAILED) {
        throw std::runtime_error(
            "SPILL_IO: could not map temporary event storage");
    }
    if (mapping.data) {
        munmap(mapping.data, mapping.capacity);
    }
    mapping.data = static_cast<std::byte *>(next);
#endif
    mapping.capacity = bytes;
}

} // namespace etl2md
