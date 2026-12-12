#ifndef SC_JSON_HPP
#define SC_JSON_HPP

#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <map>
#include <string>
#include <vector>

namespace sc {

struct Json {
    enum class Type { Null, Bool, Int, Double, String, Array, Object };

    Type type = Type::Null;
    bool bval = false;
    int64_t ival = 0;
    double dval = 0.0;
    std::string sval;
    std::vector<Json> arr;
    std::map<std::string, Json> obj;

    Json() = default;
    Json(std::nullptr_t) : type(Type::Null) {}
    Json(bool b) : type(Type::Bool), bval(b) {}
    Json(int v) : type(Type::Int), ival(v) {}
    Json(int64_t v) : type(Type::Int), ival(v) {}
    Json(uint64_t v) : type(Type::Int), ival(static_cast<int64_t>(v)) {}
    Json(double d) : type(Type::Double), dval(d) {}
    Json(const char *s) : type(Type::String), sval(s ? s : "") {}
    Json(std::string s) : type(Type::String), sval(std::move(s)) {}

    static Json array() {
        Json j;
        j.type = Type::Array;
        return j;
    }

    static Json object() {
        Json j;
        j.type = Type::Object;
        return j;
    }

    bool isNull() const { return type == Type::Null; }
    bool isBool() const { return type == Type::Bool; }
    bool isInt() const { return type == Type::Int; }
    bool isNumber() const { return type == Type::Int || type == Type::Double; }
    bool isString() const { return type == Type::String; }
    bool isArray() const { return type == Type::Array; }
    bool isObject() const { return type == Type::Object; }

    int64_t asInt(int64_t def = 0) const {
        if (type == Type::Int) return ival;
        if (type == Type::Double && std::isfinite(dval)) return static_cast<int64_t>(dval);
        return def;
    }

    bool asBool(bool def = false) const {
        return type == Type::Bool ? bval : def;
    }

    std::string asString(const std::string &def = "") const {
        return type == Type::String ? sval : def;
    }

    const Json *get(const std::string &key) const {
        if (type != Type::Object) return nullptr;
        auto it = obj.find(key);
        return it == obj.end() ? nullptr : &it->second;
    }

    bool has(const std::string &key) const { return get(key) != nullptr; }

    Json &operator[](const std::string &key) {
        if (type != Type::Object) {
            type = Type::Object;
            obj.clear();
        }
        return obj[key];
    }

    void push(Json v) {
        if (type != Type::Array) {
            type = Type::Array;
            arr.clear();
        }
        arr.push_back(std::move(v));
    }

    static void appendEscaped(std::string &out, const std::string &s) {
        out.push_back('"');
        for (unsigned char c : s) {
            switch (c) {
                case '"':  out += "\\\""; break;
                case '\\': out += "\\\\"; break;
                case '\b': out += "\\b"; break;
                case '\f': out += "\\f"; break;
                case '\n': out += "\\n"; break;
                case '\r': out += "\\r"; break;
                case '\t': out += "\\t"; break;
                default:
                    if (c < 0x20) {
                        char buf[8];
                        std::snprintf(buf, sizeof(buf), "\\u%04x", static_cast<unsigned>(c));
                        out += buf;
                    } else {
                        out.push_back(static_cast<char>(c));
                    }
                    break;
            }
        }
        out.push_back('"');
    }

    void dumpTo(std::string &out) const {
        switch (type) {
            case Type::Null:
                out += "null";
                break;
            case Type::Bool:
                out += bval ? "true" : "false";
                break;
            case Type::Int:
                out += std::to_string(ival);
                break;
            case Type::Double: {
                if (!std::isfinite(dval)) {
                    out += "null";
                } else {
                    char buf[64];
                    std::snprintf(buf, sizeof(buf), "%.17g", dval);
                    out += buf;
                }
                break;
            }
            case Type::String:
                appendEscaped(out, sval);
                break;
            case Type::Array:
                out.push_back('[');
                for (size_t i = 0; i < arr.size(); ++i) {
                    if (i > 0) out.push_back(',');
                    arr[i].dumpTo(out);
                }
                out.push_back(']');
                break;
            case Type::Object: {
                out.push_back('{');
                bool first = true;
                for (const auto &kv : obj) {
                    if (!first) out.push_back(',');
                    first = false;
                    appendEscaped(out, kv.first);
                    out.push_back(':');
                    kv.second.dumpTo(out);
                }
                out.push_back('}');
                break;
            }
        }
    }

    std::string dump() const {
        std::string out;
        out.reserve(128);
        dumpTo(out);
        return out;
    }

    struct Parser {
        const char *p;
        const char *end;
        int depth = 0;

        void skipWs() {
            while (p < end && (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n')) ++p;
        }

        static bool parseHex4(const char *s, uint32_t &out) {
            out = 0;
            for (int i = 0; i < 4; ++i) {
                unsigned char c = static_cast<unsigned char>(s[i]);
                uint32_t v = 0;
                if (c >= '0' && c <= '9') v = c - '0';
                else if (c >= 'a' && c <= 'f') v = c - 'a' + 10;
                else if (c >= 'A' && c <= 'F') v = c - 'A' + 10;
                else return false;
                out = (out << 4) | v;
            }
            return true;
        }

        static void appendUtf8(std::string &out, uint32_t cp) {
            if (cp <= 0x7F) {
                out.push_back(static_cast<char>(cp));
            } else if (cp <= 0x7FF) {
                out.push_back(static_cast<char>(0xC0 | (cp >> 6)));
                out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
            } else if (cp <= 0xFFFF) {
                out.push_back(static_cast<char>(0xE0 | (cp >> 12)));
                out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
                out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
            } else if (cp <= 0x10FFFF) {
                out.push_back(static_cast<char>(0xF0 | (cp >> 18)));
                out.push_back(static_cast<char>(0x80 | ((cp >> 12) & 0x3F)));
                out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
                out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
            }
        }

        bool parseString(std::string &out) {
            if (p >= end || *p != '"') return false;
            ++p;
            out.clear();
            while (p < end) {
                unsigned char c = static_cast<unsigned char>(*p++);
                if (c == '"') return true;
                if (c < 0x20) return false;
                if (c != '\\') {
                    out.push_back(static_cast<char>(c));
                    continue;
                }
                if (p >= end) return false;
                char e = *p++;
                switch (e) {
                    case '"':  out.push_back('"'); break;
                    case '\\': out.push_back('\\'); break;
                    case '/':  out.push_back('/'); break;
                    case 'b':  out.push_back('\b'); break;
                    case 'f':  out.push_back('\f'); break;
                    case 'n':  out.push_back('\n'); break;
                    case 'r':  out.push_back('\r'); break;
                    case 't':  out.push_back('\t'); break;
                    case 'u': {
                        if (end - p < 4) return false;
                        uint32_t cp = 0;
                        if (!parseHex4(p, cp)) return false;
                        p += 4;
                        if (cp >= 0xD800 && cp <= 0xDBFF) {
                            if (end - p >= 6 && p[0] == '\\' && p[1] == 'u') {
                                uint32_t low = 0;
                                if (!parseHex4(p + 2, low) || low < 0xDC00 || low > 0xDFFF) return false;
                                p += 6;
                                cp = 0x10000 + (((cp - 0xD800) << 10) | (low - 0xDC00));
                            } else {
                                return false;
                            }
                        } else if (cp >= 0xDC00 && cp <= 0xDFFF) {
                            return false;
                        }
                        appendUtf8(out, cp);
                        break;
                    }
                    default:
                        return false;
                }
            }
            return false;
        }

        bool parseNumber(Json &out) {
            const char *start = p;
            bool neg = false;
            if (p < end && *p == '-') { neg = true; ++p; }
            if (p >= end) return false;
            if (*p == '0') {
                ++p;
            } else if (*p >= '1' && *p <= '9') {
                while (p < end && *p >= '0' && *p <= '9') ++p;
            } else {
                return false;
            }
            bool is_float = false;
            if (p < end && *p == '.') {
                is_float = true;
                ++p;
                if (p >= end || *p < '0' || *p > '9') return false;
                while (p < end && *p >= '0' && *p <= '9') ++p;
            }
            if (p < end && (*p == 'e' || *p == 'E')) {
                is_float = true;
                ++p;
                if (p < end && (*p == '+' || *p == '-')) ++p;
                if (p >= end || *p < '0' || *p > '9') return false;
                while (p < end && *p >= '0' && *p <= '9') ++p;
            }
            std::string tok(start, static_cast<size_t>(p - start));
            if (!is_float) {
                char *ep = nullptr;
                long long v = std::strtoll(tok.c_str(), &ep, 10);
                if (ep && *ep == '\0' && !(neg && v > 0)) {
                    out = Json(static_cast<int64_t>(v));
                    return true;
                }
            }
            char *ep = nullptr;
            double d = std::strtod(tok.c_str(), &ep);
            if (!ep || *ep != '\0') return false;
            out = Json(d);
            return true;
        }

        bool parseValue(Json &out) {
            skipWs();
            if (p >= end || depth > 64) return false;
            char c = *p;
            if (c == 'n') {
                if (end - p < 4 || std::memcmp(p, "null", 4) != 0) return false;
                p += 4;
                out = Json(nullptr);
                return true;
            }
            if (c == 't') {
                if (end - p < 4 || std::memcmp(p, "true", 4) != 0) return false;
                p += 4;
                out = Json(true);
                return true;
            }
            if (c == 'f') {
                if (end - p < 5 || std::memcmp(p, "false", 5) != 0) return false;
                p += 5;
                out = Json(false);
                return true;
            }
            if (c == '"') {
                std::string s;
                if (!parseString(s)) return false;
                out = Json(std::move(s));
                return true;
            }
            if (c == '[') {
                ++p;
                ++depth;
                out = Json::array();
                skipWs();
                if (p < end && *p == ']') { ++p; --depth; return true; }
                while (p < end) {
                    Json elem;
                    if (!parseValue(elem)) return false;
                    out.arr.push_back(std::move(elem));
                    skipWs();
                    if (p < end && *p == ',') { ++p; continue; }
                    if (p < end && *p == ']') { ++p; --depth; return true; }
                    return false;
                }
                return false;
            }
            if (c == '{') {
                ++p;
                ++depth;
                out = Json::object();
                skipWs();
                if (p < end && *p == '}') { ++p; --depth; return true; }
                while (p < end) {
                    skipWs();
                    std::string key;
                    if (!parseString(key)) return false;
                    skipWs();
                    if (p >= end || *p != ':') return false;
                    ++p;
                    Json val;
                    if (!parseValue(val)) return false;
                    out.obj[std::move(key)] = std::move(val);
                    skipWs();
                    if (p < end && *p == ',') { ++p; continue; }
                    if (p < end && *p == '}') { ++p; --depth; return true; }
                    return false;
                }
                return false;
            }
            if (c == '-' || (c >= '0' && c <= '9')) {
                return parseNumber(out);
            }
            return false;
        }
    };

    static bool parse(const char *data, size_t len, Json &out) {
        if (!data) return false;
        Parser parser{data, data + len, 0};
        if (!parser.parseValue(out)) return false;
        parser.skipWs();
        return parser.p == parser.end;
    }

    static bool parse(const std::string &s, Json &out) {
        return parse(s.data(), s.size(), out);
    }
};

} // namespace sc

#endif // SC_JSON_HPP
