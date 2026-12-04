#pragma once

#include "artifacts.hpp"
#include "protocol.hpp"

#include "etl2md/query.hpp"

#include <map>

namespace etl2md::mcp {

class Session {
  public:
    Session(fs::path input, Artifacts artifacts, fs::path symbols);
    Json dispatch(const Json &message, RequestControl &request);

  private:
    struct OpenCapture {
        CaptureSnapshot snapshot;
        EventPageCache pages;
        fs::path source;
        std::uintmax_t source_size{};
        fs::file_time_type source_modified{};
        fs::path local_symbols;
    };

    Result<std::string> call(std::string_view name, const Json &args,
                             RequestControl &request, Json &structured);
    Result<std::string> open_capture(const Json &args, RequestControl &request,
                                     Json &structured);
    Result<std::string> describe(const std::string &handle, const CaptureSnapshot &snapshot,
                                  const Json &args, RequestControl &request, Json &structured);
    Result<std::string> query_tool(std::string_view name, const std::string &handle,
                                    OpenCapture &opened, const Json &args,
                                    RequestControl &request, Json &structured);
    Result<std::string> inspect_stack(const OpenCapture &opened, const std::string &handle,
                                      const std::string &path, const Json &args, const QuerySpec &spec,
                                      RequestControl &request, Json &structured);
    Result<std::string> export_capture(OpenCapture &opened, const QuerySpec &spec, bool headers_only,
                                       RequestControl &request);
    Result<std::string> compare(const Json &args, RequestControl &request, Json &structured);
    Result<std::string> publish(const std::string &path, std::string text,
                                RequestControl &request);

    fs::path input_;
    Artifacts artifacts_;
    fs::path symbol_root_;
    std::map<std::string, OpenCapture> captures_;
    std::size_t last_capture_{};
    bool negotiated_{};
    bool initialized_{};
};

} // namespace etl2md::mcp
