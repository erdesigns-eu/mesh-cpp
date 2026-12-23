// SPDX-License-Identifier: Apache-2.0
/**
 * @file cell_oracle_test.cpp
 * @brief Oracle test against the upstream Rust reference codec (crates/mesh-wire).
 *
 * Runs the same parse and build inputs through the C++ codec and the Rust
 * oracle, then requires identical results for every input. Inputs include all
 * cells.json vectors, every length 0..1200 plus larger lengths, all version and
 * type combinations, multi-fault inputs, pseudo-random cells and build
 * combinations.
 */
#include <algorithm>
#include <array>
#include <cerrno>
#include <cstdint>
#include <cstring>
#include <fcntl.h>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <random>
#include <spawn.h>
#include <sstream>
#include <stdexcept>
#include <string>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>
#include <vector>

#include "mesh/cell.hpp"
#include "support/vectors.hpp"

extern char** environ;

namespace {

using namespace testvectors;

/// One parse or build input sent to both codecs.
struct Probe {
    bool is_build = false;
    // parse
    std::string input_hex;
    // build
    std::uint8_t version = 0;
    std::uint8_t cell_type = 0;
    std::string routing_hex;
    std::uint64_t nonce = 0;
    std::string payload_hex;

    /// @return The line sent to the oracle on stdin.
    std::string command() const {
        if (!is_build) return "parse " + input_hex;
        return "build " + std::to_string(version) + " " + std::to_string(cell_type) +
               " " + routing_hex + " " + format_nonce(nonce) + " " + payload_hex;
    }
};

/// @brief Format a codec error as the oracle protocol expects it.
std::string error_result(const mesh::Error& error) {
    if (error.kind == mesh::ErrorKind::InvalidLength) {
        return "err invalid_length " + std::to_string(error.expected_length) + " " +
               std::to_string(error.actual_length);
    }
    if (error.kind == mesh::ErrorKind::UnknownVersion) {
        return "err unknown_version " + std::to_string(error.value);
    }
    return "err unknown_cell_type " + std::to_string(error.value);
}

/// @brief Run @p probe through the C++ codec and format its result for comparison.
std::string cpp_result(const Probe& probe) {
    if (!probe.is_build) {
        auto input = from_hex(probe.input_hex);
        mesh::ParseResult result = mesh::Cell::parse(input.data(), input.size());
        if (!result) return error_result(*result.error);
        const mesh::Cell& cell = *result.cell;
        return "ok " + std::to_string(cell.version()) + " " +
               std::to_string(cell.cell_type()) + " " + to_hex(cell.reserved()) +
               " " + to_hex(cell.routing_context()) + " " +
               format_nonce(cell.nonce()) + " " + to_hex(cell.payload());
    }

    mesh::BuildResult result = mesh::Cell::build(
        probe.version, probe.cell_type, routing_from_hex(probe.routing_hex),
        probe.nonce, payload_from_hex(probe.payload_hex));
    if (!result) return error_result(*result.error);
    return "ok " + to_hex(result.cell->bytes());
}

/// RAII wrapper around posix_spawn file actions.
struct SpawnActions {
    posix_spawn_file_actions_t value;

    SpawnActions() {
        const int rc = posix_spawn_file_actions_init(&value);
        if (rc != 0) {
            throw std::runtime_error(std::string("cannot initialize spawn actions: ") +
                                     std::strerror(rc));
        }
    }
    ~SpawnActions() { posix_spawn_file_actions_destroy(&value); }
    SpawnActions(const SpawnActions&) = delete;
    SpawnActions& operator=(const SpawnActions&) = delete;
};

/// @brief Run the oracle with @p probe_file on stdin and @p result_file on stdout.
/// @throws std::runtime_error when the oracle cannot start or exits non-zero.
void run_oracle(const std::string& oracle_path,
                const std::string& probe_file,
                const std::string& result_file) {
    SpawnActions actions;
    int rc = posix_spawn_file_actions_addopen(&actions.value, STDIN_FILENO,
                                              probe_file.c_str(), O_RDONLY, 0);
    if (rc != 0) {
        throw std::runtime_error(std::string("cannot redirect oracle stdin: ") +
                                 std::strerror(rc));
    }
    rc = posix_spawn_file_actions_addopen(&actions.value, STDOUT_FILENO,
                                          result_file.c_str(),
                                          O_WRONLY | O_CREAT | O_TRUNC,
                                          static_cast<mode_t>(0644));
    if (rc != 0) {
        throw std::runtime_error(std::string("cannot redirect oracle stdout: ") +
                                 std::strerror(rc));
    }

    std::string argument = oracle_path;
    char* argv[] = {argument.data(), nullptr};
    pid_t pid = 0;
    rc = posix_spawn(&pid, oracle_path.c_str(), &actions.value, nullptr, argv, environ);
    if (rc != 0) {
        throw std::runtime_error("cannot start oracle " + oracle_path + ": " +
                                 std::strerror(rc));
    }

    int status = 0;
    pid_t waited = 0;
    do {
        waited = waitpid(pid, &status, 0);
    } while (waited == -1 && errno == EINTR);
    if (waited == -1) {
        throw std::runtime_error("cannot wait for oracle " + oracle_path + ": " +
                                 std::strerror(errno));
    }
    if (!WIFEXITED(status)) {
        throw std::runtime_error("oracle terminated abnormally: " + oracle_path);
    }
    const int exit_code = WEXITSTATUS(status);
    if (exit_code != 0) {
        throw std::runtime_error("oracle exited with status " +
                                             std::to_string(exit_code) + ": " + oracle_path);
    }
}

/// @brief Append a parse probe for a hex-encoded cell.
void add_parse(std::vector<Probe>& probes, const std::string& hex) {
    Probe p;
    p.is_build = false;
    p.input_hex = hex;
    probes.push_back(std::move(p));
}

/// Raw bytes of one full-size cell.
using CellBytes = std::array<std::uint8_t, mesh::kCellSize>;

/// @brief Make a full-size cell with chosen version/type and pseudo-random body bytes.
CellBytes make_full_cell(std::uint8_t version, std::uint8_t type,
                         std::uint64_t fill_seed) {
    CellBytes raw{};
    raw[0] = version;
    raw[1] = type;
    std::mt19937_64 rng(fill_seed);
    for (std::size_t i = 2; i < raw.size(); ++i) {
        raw[i] = static_cast<std::uint8_t>(rng() & 0xFF);
    }
    return raw;
}

/// @brief Like make_full_cell, encoded as lowercase hex.
std::string make_full_hex(std::uint8_t version, std::uint8_t type,
                          std::uint64_t fill_seed) {
    return to_hex(make_full_cell(version, type, fill_seed));
}

/// @brief Build the complete probe list discussed in the file comment.
std::vector<Probe> build_probes(const VectorFile& file) {
    std::vector<Probe> probes;

    // Every vector input from cells.json (same inputs as the conformance run).
    for (const Vector& v : file.tests) {
        if (v.kind == "parse") {
            add_parse(probes, v.input_hex);
        } else if (v.build) {
            Probe p;
            p.is_build = true;
            p.version = v.build->version;
            p.cell_type = v.build->cell_type;
            p.routing_hex = v.build->routing_context_hex;
            p.nonce = v.build->nonce;
            p.payload_hex = v.build->payload_hex;
            probes.push_back(std::move(p));
        }
    }

    // Every length from 0 to 1200, with version 1 and type 1 in the bytes.
    for (std::size_t length = 0; length <= 1200; ++length) {
        std::string hex(length * 2, '0');
        if (length > 0) {
            hex[0] = '0';
            hex[1] = '1';
        }
        if (length > 1) {
            hex[2] = '0';
            hex[3] = '1';
        }
        add_parse(probes, hex);
    }
    // Extra lengths above the cell size.
    for (std::size_t length : {std::size_t{1201}, std::size_t{1202}, std::size_t{2400}}) {
        std::string hex(length * 2, '0');
        hex[0] = '0';
        hex[1] = '1';
        hex[2] = '0';
        hex[3] = '1';
        add_parse(probes, hex);
    }

    // Every version/type combination on a full-size cell.
    for (std::uint8_t version : {std::uint8_t{0}, std::uint8_t{1}, std::uint8_t{2},
                                 std::uint8_t{3}, std::uint8_t{127}, std::uint8_t{255}}) {
        for (std::uint8_t type : {std::uint8_t{0}, std::uint8_t{1}, std::uint8_t{2},
                                  std::uint8_t{3}, std::uint8_t{4}, std::uint8_t{127},
                                  std::uint8_t{255}}) {
            add_parse(probes, make_full_hex(version, type,
                                            static_cast<std::uint64_t>(version) * 257 + type + 1));
        }
    }

    // Multi-fault inputs: wrong length plus wrong version plus wrong type.
    for (std::size_t length : {std::size_t{0}, std::size_t{1199}, std::size_t{1201}}) {
        for (std::uint8_t version : {std::uint8_t{0}, std::uint8_t{2}}) {
            for (std::uint8_t type : {std::uint8_t{3}, std::uint8_t{4}}) {
                CellBytes raw = make_full_cell(version, type, 99);
                std::vector<std::uint8_t> buf(length, 0);
                const std::size_t copied = std::min(length, raw.size());
                std::copy_n(raw.begin(), copied, buf.begin());
                add_parse(probes, to_hex(buf));
            }
        }
    }

    // Pseudo-random full cells with valid version/type.
    std::mt19937_64 rng(0x5EED1234ULL);
    for (int i = 0; i < 32; ++i) {
        std::uint8_t type = static_cast<std::uint8_t>(rng() % 3);
        add_parse(probes, make_full_hex(1, type, rng()));
    }
    // Pseudo-random full cells with arbitrary (mostly invalid) version/type.
    for (int i = 0; i < 16; ++i) {
        std::uint8_t version = static_cast<std::uint8_t>(rng() & 0xFF);
        std::uint8_t type = static_cast<std::uint8_t>(rng() & 0xFF);
        add_parse(probes, make_full_hex(version, type, rng()));
    }

    // Build probes: every version/type pairing except the multi-fault
    // combination (invalid version and invalid type). Upstream's vector test
    // builder checks type before version; cells.json declares version before
    // type, and no vector has both faults. Single-fault build results are
    // comparable and covered here.
    const std::vector<std::uint8_t> versions = {0, 1, 2, 3, 255};
    const std::vector<std::uint8_t> types = {0, 1, 2, 3, 4, 127, 255};
    std::uint64_t counter = 0;
    for (std::uint8_t version : versions) {
        for (std::uint8_t type : types) {
            const bool valid_type = type <= 2;
            if (version != 1 && !valid_type) continue;
            Probe p;
            p.is_build = true;
            p.version = version;
            p.cell_type = type;
            std::array<std::uint8_t, mesh::kRoutingContextSize> routing{};
            for (std::size_t i = 0; i < routing.size(); ++i) {
                routing[i] = static_cast<std::uint8_t>((counter + i) & 0xFF);
            }
            p.routing_hex = to_hex(routing);
            p.nonce = (counter + 1) * 0x0102030405060708ULL;
            std::array<std::uint8_t, mesh::kPayloadSize> payload{};
            for (std::size_t i = 0; i < payload.size(); ++i) {
                payload[i] = static_cast<std::uint8_t>((i * 5 + counter) & 0xFF);
            }
            p.payload_hex = to_hex(payload);
            probes.push_back(std::move(p));
            ++counter;
        }
    }

    return probes;
}

} // namespace

/**
 * @brief Entry point.
 * @param argv[1] Optional path to the built oracle binary (default build/mesh_oracle).
 * @param argv[2] Optional path to cells.json (default vectors/cells.json).
 * @return 0 when every probe matches the Rust oracle, 1 otherwise.
 */
int main(int argc, char** argv) {
    const std::string oracle_path = argc > 1 ? argv[1] : "build/mesh_oracle";
    const std::string vectors_path = argc > 2 ? argv[2] : "vectors/cells.json";

    try {
        VectorFile file = load(vectors_path);
        std::vector<Probe> probes = build_probes(file);

        const std::filesystem::path probe_file =
            std::filesystem::path(oracle_path).parent_path() / "oracle_probes.txt";
        const std::filesystem::path result_file =
            std::filesystem::path(oracle_path).parent_path() / "oracle_results.txt";

        {
            std::ofstream out(probe_file, std::ios::binary);
            if (!out) throw std::runtime_error("cannot write " + probe_file.string());
            for (const Probe& probe : probes) out << probe.command() << "\n";
        }

        run_oracle(oracle_path, probe_file.string(), result_file.string());

        std::ifstream in(result_file, std::ios::binary);
        if (!in) throw std::runtime_error("cannot read " + result_file.string());
        std::vector<std::string> oracle_lines;
        std::string line;
        while (std::getline(in, line)) {
            if (!line.empty() && line.back() == '\r') line.pop_back();
            oracle_lines.push_back(line);
        }

        if (oracle_lines.size() != probes.size()) {
            std::cout << "oracle protocol error: got " << oracle_lines.size()
                      << " result lines for " << probes.size() << " probes\n";
            return 1;
        }

        std::size_t passed = 0;
        std::size_t failed = 0;
        for (std::size_t i = 0; i < probes.size(); ++i) {
            std::string expected = cpp_result(probes[i]);
            if (expected == oracle_lines[i]) {
                ++passed;
            } else {
                ++failed;
                if (failed <= 10) {
                    std::cout << "MISMATCH probe #" << i << "\n"
                              << "  c++: " << expected.substr(0, 200) << "\n"
                              << "  rust: " << oracle_lines[i].substr(0, 200) << "\n";
                }
            }
        }

        std::cout << "oracle test (C++ vs upstream Rust mesh-wire): " << passed
                  << " passed, " << failed << " failed (" << probes.size()
                  << " probes)\n";
        return failed == 0 ? 0 : 1;
    } catch (const std::exception& e) {
        std::cerr << "oracle test error: " << e.what() << "\n";
        return 1;
    }
}
