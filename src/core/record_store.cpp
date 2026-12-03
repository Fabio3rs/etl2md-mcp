#include "etl2md/record_store.hpp"

#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>

#include <filesystem>
#include <random>
#endif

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
#ifdef _WIN32
    if (!mapping_) {
        auto mapping = std::make_unique<Impl>();
        if (!mapping->open()) {
            throw std::runtime_error(
                "SPILL_IO: could not create temporary event storage");
        }
        mapping_ = std::move(mapping);
    }
    auto &mapping = *mapping_;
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
    mapping.capacity = bytes;
#else
    throw std::runtime_error(
        "SPILL_UNAVAILABLE: disk-backed events require Windows");
#endif
}

} // namespace etl2md
