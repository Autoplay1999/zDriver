
#include <cstdint>
#include <filesystem>
#include <iostream>
#include <fstream>
#include <string>
#include <sstream>
#include <iomanip>
#include <algorithm>

#include <zd_encoder.hpp>

int main(int argc, char** argv) {
    std::filesystem::path appPath = argv[0];

    if (argc < 2) {
        std::cout << "Usage: " << appPath.filename().string() << " <path>" << std::endl;
        return 1;
    }

    std::filesystem::path inputPath = argv[1];
    std::filesystem::path outputPath = inputPath.parent_path() / (inputPath.stem().string() + "_res.h");
    auto fileName = inputPath.stem().string();
    std::transform(fileName.begin(), fileName.end(), fileName.begin(), [](unsigned char c) { return std::toupper(c); });

#pragma region Read File

    std::ifstream file(inputPath, std::ios::binary | std::ios::ate);

    if (!file.is_open()) {
        std::cout << "Failed to open file: " << argv[1] << std::endl;
        return 1;
    }

    auto fileSize = static_cast<size_t>(file.tellg());
    file.seekg(0, std::ios::beg);

    std::string buffer;
    buffer.resize(fileSize);

    if (!file.read((char*)buffer.data(), fileSize)) {
        std::cout << "Failed to read file: " << argv[1] << std::endl;
        return 1;
    }

    file.close();

#pragma endregion
#pragma region Pack

    std::string_view key = "\x59\x1C\xDC\xA8\x57\xC1\xFB\x60\xAD\x77\x9F\x3E\x15\x24\xCB\x2B\x27\x3F\xE5\x31\x24\xF6\xC9\x05\x11\x8D\x7E\x9F\xC7\x90\x68\xA0";
    std::string_view sig = "\x61\x09\x42\xA3";
    auto encData = zd::encoder::encode(buffer, key, sig);

#pragma endregion
#pragma region Write Source

    auto realFileSize = encData->size();
    auto alignSize = static_cast<size_t>(ceil(double(realFileSize) / sizeof(uint64_t)));
    auto remainder = realFileSize % sizeof(uint64_t);

    if (remainder) {
        encData->resize(alignSize * sizeof(uint64_t));
    }

    std::stringstream ss;

    ss << "#ifndef __" << fileName << "_RES_H__" << std::endl;
    ss << "#define __" << fileName << "_RES_H__" << std::endl;
    ss << std::endl;
    ss << "constexpr unsigned long RES_" << fileName << "_SIZE = " << realFileSize << ";" << std::endl;
    ss << "constexpr unsigned long long RES_" << fileName << "_DATA[" << alignSize << "]{" << std::endl;

    for (size_t i = 0; i < alignSize; ++i) {
        auto l = (i % 4);

        if (i == 0 && l == 0)
            ss << "    ";
        else if (i > 0 && l == 0)
            ss << ",\n    ";
        else
            ss << ", ";

        ss << "0x" << std::hex << std::setw(16) << std::setfill('0') << std::uppercase << *(uint64_t*)(encData->data() + i * 8);
    }

    ss << std::endl;
    ss << "};" << std::endl;
    ss << std::endl;
    ss << "#endif // __" << fileName << "_RES_H__";

#pragma endregion
#pragma region Write File

    std::ofstream fileOut(outputPath, std::ios::binary);

    if (!fileOut) {
        std::cout << "Failed to create file: " << fileName + ".h" << std::endl;
        return 2;
    }

    fileOut << ss.rdbuf();
    fileOut.close();

#pragma endregion

    return 0;
}