#include <iostream>
#include <string>
#include <fstream>
#include <curl/curl.h>
#include <Windows.h>
#include <tlhelp32.h>
#include <iomanip>
#include <winevt.h>
#include <sstream>
#include <nlohmann/json.hpp>
#include <filesystem>
#include <iphlpapi.h>
#include <vector>
#include <unordered_map>
#include <chrono>
#include <mutex>
#include <winsock2.h>
#include <ws2tcpip.h>
#include <winhttp.h>
#include <shlobj.h>
#include <set>
#include <aclapi.h>
#include <accctrl.h>
#include <shellapi.h>
#include <psapi.h>
#include <unordered_set>
#include <thread>
#define CURL_STATICLIB


#pragma comment(lib, "psapi.lib")
#pragma comment(lib, "wevtapi.lib")
#pragma comment(lib, "IPHLPAPI.lib")
#pragma comment(lib, "ws2_32.lib")
#pragma comment(lib, "winhttp.lib")

using json = nlohmann::json;




// === КОНФИГУРАЦИЯ ===
std::string g_server_url;
const std::string AGENT_AUTH_TOKEN = "my_secret_token_123"; // Статический токен агента (пример)
const int WINDOW_SIZE = 10;
int THRESHOLD_CONNECTIONS = 100;
float TRAFFIC_THRESHOLD_MB = 50.0f;

static bool g_is_isolated_state = false;
static std::string g_server_interface_name = "";
std::vector<std::chrono::system_clock::time_point> connection_timestamps;
std::unordered_map<std::string, std::chrono::system_clock::time_point> recent_connections;
std::mutex timestamp_mutex;

// Глобальные переменные для OTX
std::unordered_set<std::string> g_malicious_ip_set;
std::unordered_set<std::string> g_malicious_executable_names;
std::mutex g_executable_set_mutex;
std::mutex g_ip_set_mutex;
const std::string OTX_API_KEY = "e30a10f48be845ae3c6ced4fb93d9f3dd09a8620f8571357b23bcc3b89019c77";
const std::string OTX_PULSE_API_URL = "https://otx.alienvault.com/api/v1/pulses/subscribed/?limit=5&sort=-created";

// Переменные для отслеживания файла hosts
static std::string g_initial_hosts_content = "";
static size_t g_initial_hosts_hash = 0;
static bool g_hosts_initial_content_loaded = false; // Флаг, что начальное содержимое загружено

// Глобальные переменные для UBA
std::map<int, std::unordered_map<std::string, int>> g_behavior_profile; // Профиль поведения
std::unordered_set<std::string> g_current_session_apps; // Текущая сессия
int g_current_hour = -1; // Текущий час (для профиля)
const int g_anomaly_threshold_count = 2; // Порог "аномальности" (пример)

// 
bool IsUserAdmin() {
    BOOL isAdmin = FALSE;
    PSID adminGroup = NULL;

    SID_IDENTIFIER_AUTHORITY ntAuthority = SECURITY_NT_AUTHORITY;
    if (AllocateAndInitializeSid(&ntAuthority, 2, SECURITY_BUILTIN_DOMAIN_RID,
        DOMAIN_ALIAS_RID_ADMINS, 0, 0, 0, 0, 0, 0, &adminGroup)) {
        CheckTokenMembership(NULL, adminGroup, &isAdmin);
        FreeSid(adminGroup);
    }
    return isAdmin == TRUE;
}

// Создание и настройка CURL-хендл с общими параметрами
CURL* create_configured_curl_handle() {
    CURL* curl = curl_easy_init();
    if (curl) {
        curl_easy_setopt(curl, CURLOPT_SSL_VERIFYPEER, 0L);
        curl_easy_setopt(curl, CURLOPT_SSL_VERIFYHOST, 0L);
        curl_easy_setopt(curl, CURLOPT_TIMEOUT, 15L); 
    }
    return curl;
}

// Функция создания ACL
bool SetRegistryKeySecure(HKEY hKey) {
    SID_IDENTIFIER_AUTHORITY ntAuthority = SECURITY_NT_AUTHORITY;
    PSID pSystemSid = nullptr;
    PSID pAdminsSid = nullptr;
    bool success = false;
    {
        // Получаем SID для SYSTEM 
        if (!AllocateAndInitializeSid(&ntAuthority, 1, SECURITY_LOCAL_SYSTEM_RID, 0, 0, 0, 0, 0, 0, 0, &pSystemSid)) {
            std::cout << "[SECURITY] ERROR: AllocateAndInitializeSid for SYSTEM failed. Error: " << GetLastError() << std::endl;
            goto cleanup; // Переход к завершению
        }
        std::cout << "[SECURITY] SYSTEM SID allocated." << std::endl;

        // Получаем SID для Administrators 
        if (!AllocateAndInitializeSid(&ntAuthority, 2, SECURITY_BUILTIN_DOMAIN_RID, DOMAIN_ALIAS_RID_ADMINS, 0, 0, 0, 0, 0, 0, &pAdminsSid)) {
            std::cout << "[SECURITY] ERROR: AllocateAndInitializeSid for Administrators failed. Error: " << GetLastError() << std::endl;
            goto cleanup;
        }
        std::cout << "[SECURITY] Administrators SID allocated." << std::endl;

        // Подсчитываем размер ACL
        DWORD dwAclSize = sizeof(ACL) +
            sizeof(ACCESS_ALLOWED_ACE) - sizeof(DWORD) + GetLengthSid(pSystemSid) +
            sizeof(ACCESS_ALLOWED_ACE) - sizeof(DWORD) + GetLengthSid(pAdminsSid);

        // Выделяем память для ACL 
        PACL pAcl = (PACL)LocalAlloc(LPTR, dwAclSize);
        if (!pAcl) {
            std::cout << "[SECURITY] ERROR: LocalAlloc for ACL failed. Error: " << GetLastError() << std::endl;
            goto cleanup;
        }
        std::cout << "[SECURITY] ACL memory allocated. Size: " << dwAclSize << std::endl;

        // Инициализируем ACL 
        if (!InitializeAcl(pAcl, dwAclSize, ACL_REVISION)) {
            std::cout << "[SECURITY] ERROR: InitializeAcl failed. Error: " << GetLastError() << std::endl;
            LocalFree(pAcl);
            goto cleanup;
        }
        std::cout << "[SECURITY] ACL initialized." << std::endl;

        // Добавляем ACE для SYSTEM 
        if (!AddAccessAllowedAce(pAcl, ACL_REVISION, KEY_ALL_ACCESS, pSystemSid)) {
            std::cout << "[SECURITY] ERROR: AddAccessAllowedAce for SYSTEM failed. Error: " << GetLastError() << std::endl;
            LocalFree(pAcl);
            goto cleanup;
        }
        std::cout << "[SECURITY] Added ACE for SYSTEM." << std::endl;

        // Добавляем ACE для Administrators 
        if (!AddAccessAllowedAce(pAcl, ACL_REVISION, KEY_ALL_ACCESS, pAdminsSid)) {
            std::cout << "[SECURITY] ERROR: AddAccessAllowedAce for Administrators failed. Error: " << GetLastError() << std::endl;
            LocalFree(pAcl);
            goto cleanup;
        }
        std::cout << "[SECURITY] Added ACE for Administrators." << std::endl;

        // Принудительно заменяем ACL у ключа 
        DWORD dwRes = SetSecurityInfo(hKey, SE_REGISTRY_KEY, DACL_SECURITY_INFORMATION | UNPROTECTED_DACL_SECURITY_INFORMATION, NULL, NULL, pAcl, NULL);
        if (dwRes != ERROR_SUCCESS) {
            std::cout << "[SECURITY] ERROR: SetSecurityInfo failed. Error code: " << dwRes << std::endl;
            LocalFree(pAcl);
            goto cleanup;
        }
        std::cout << "[SECURITY] Successfully applied (and replaced) ACL to registry key." << std::endl;
        success = true; 

        // Освобождаем ACL после применения
        LocalFree(pAcl);
    }

cleanup:
    if (pSystemSid) FreeSid(pSystemSid);
    if (pAdminsSid) FreeSid(pAdminsSid);
    // pAcl уже освобождён в блоке
    return success;
}

// Функция записи информации в реестр
bool write_server_url_to_registry(const std::string& url) {
    const char* reg_path = "SOFTWARE\\Policies\\EDR";
    const char* value_name = "ServerURL";
    HKEY hKey;
    
    LONG result = RegCreateKeyExA(HKEY_LOCAL_MACHINE, reg_path, 0, NULL,
        REG_OPTION_NON_VOLATILE, KEY_WRITE | WRITE_DAC, NULL, &hKey, NULL);
    if (result != ERROR_SUCCESS) {
        std::cout << "[CONFIG] Failed to create/open registry key. Error: " << result << std::endl;
        return false;
    }

    if (!SetRegistryKeySecure(hKey)) {
        std::cout << "[CONFIG] WARNING: Failed to apply ACL to registry key." << std::endl;
    }
    else {
        std::cout << "[CONFIG] ACL applied successfully." << std::endl;
    }

    // Записываем значение
    result = RegSetValueExA(hKey, value_name, 0, REG_SZ,
        (const BYTE*)url.c_str(), url.length() + 1);
    RegCloseKey(hKey);

    if (result == ERROR_SUCCESS) {
        std::cout << "[CONFIG] Successfully wrote server URL to registry: " << url << std::endl;
        return true;
    }
    else {
        std::cout << "[CONFIG] Failed to write to registry. Error: " << result << std::endl;
        return false;
    }
}

// Функция чтения реестра
std::string read_server_url_from_registry() {
    const char* reg_path = "SOFTWARE\\Policies\\EDR";
    const char* value_name = "ServerURL";
    HKEY hKey;

    if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, reg_path, 0, KEY_READ, &hKey) != ERROR_SUCCESS) {
        std::cout << "[CONFIG] Registry key not found." << std::endl;
        return "";
    }

    DWORD type = 0;
    DWORD size = 0;

    LONG result = RegQueryValueExA(hKey, value_name, nullptr, &type, nullptr, &size);
    if (result != ERROR_SUCCESS || type != REG_SZ) {
        std::cout << "[CONFIG] Registry value not found or invalid type." << std::endl;
        RegCloseKey(hKey);
        return "";
    }

    if (size == 0 || size > 1024) {
        std::cout << "[CONFIG] Registry value size is invalid (" << size << " bytes)." << std::endl;
        RegCloseKey(hKey);
        return "";
    }

    std::vector<char> buffer(size);
    result = RegQueryValueExA(hKey, value_name, nullptr, &type, (LPBYTE)buffer.data(), &size);
    RegCloseKey(hKey);

    if (result != ERROR_SUCCESS) {
        std::cout << "[CONFIG] Failed to read registry value." << std::endl;
        return "";
    }

    std::string url(buffer.data());
    url.erase(0, url.find_first_not_of(" \t"));
    url.erase(url.find_last_not_of(" \t") + 1);

    if (url.empty()) {
        std::cout << "[CONFIG] Registry value is empty." << std::endl;
        return "";
    }

    if (!(url.substr(0, 8) == "https://" || url.substr(0, 7) == "http://")) {
        std::cout << "[CONFIG] WARNING: Invalid URL protocol in registry." << std::endl;
        return "";
    }

    size_t host_start = (url[4] == 's') ? 8 : 7;
    size_t host_end = url.find(':', host_start);
    if (host_end == std::string::npos) {
        host_end = url.find('/', host_start);
    }
    if (host_end == std::string::npos) {
        host_end = url.length();
    }
    std::string host = url.substr(host_start, host_end - host_start);

    if (host.empty() || host == "ip_address") {
        std::cout << "[CONFIG] WARNING: Invalid or placeholder host in URL." << std::endl;
        return "";
    }

    bool is_valid_ip = (host.find_first_not_of("0123456789.") == std::string::npos);
    bool is_valid_hostname = (host.find_first_not_of(
        "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.-"
    ) == std::string::npos);

    if (!is_valid_ip && !is_valid_hostname) {
        std::cout << "[CONFIG] WARNING: Host contains invalid characters." << std::endl;
        return "";
    }

    // Проверка порта 
    if (host_end < url.length() && url[host_end] == ':') {
        size_t port_start = host_end + 1;
        size_t port_end = url.find('/', port_start);
        if (port_end == std::string::npos) {
            port_end = url.length();
        }
        std::string port_str = url.substr(port_start, port_end - port_start);
        try {
            int port = std::stoi(port_str);
            if (port != 8000) { // Разрешён только 8000, можно добавить другие, если нужно
                std::cout << "[CONFIG] WARNING: Non-standard port " << port << " found in registry URL (expected 8000). Ignoring." << std::endl;
                return "";
            }
        }
        catch (...) {
            std::cout << "[CONFIG] WARNING: Invalid port format in registry URL." << std::endl;
            return "";
        }
    }
    else {
        // Если порт не указан, он по умолчанию 443 для HTTPS -> ошибка
        std::cout << "[CONFIG] WARNING: No port specified in registry URL. Expected :8000. Ignoring." << std::endl;
        return "";
    }
   
    std::cout << "[CONFIG] Loaded server URL from registry: " << url << std::endl;
    return url;
}

// Проверка подключения к серверу (только TCP)
bool test_server_connection(const std::string& url, int timeout_seconds = 10) {
    std::cout << "[CONFIG] Testing connection to: " << url << std::endl;
    CURL* curl = create_configured_curl_handle();
    if (!curl) {
        std::cout << "[CONFIG] Failed to initialize CURL" << std::endl;
        return false;
    }
    std::string test_url = url + "/api/register/";
    curl_easy_setopt(curl, CURLOPT_URL, test_url.c_str());
    curl_easy_setopt(curl, CURLOPT_CONNECT_ONLY, 1L);
    curl_easy_setopt(curl, CURLOPT_TIMEOUT, timeout_seconds);

    CURLcode res = curl_easy_perform(curl);
    curl_easy_cleanup(curl);
    if (res == CURLE_OK) {
        std::cout << "[CONFIG] Connection successful" << std::endl;
        return true;
    }
    else {
        std::cout << "[CONFIG] Connection failed: " << curl_easy_strerror(res) << std::endl;
        return false;
    }
}

// Загружает конфигурацию только из реестра
std::string load_config_from_registry() {
    std::string registry_url = read_server_url_from_registry();
    if (!registry_url.empty()) {
        std::cout << "[CONFIG] Found URL in registry: " << registry_url << std::endl;

        // Проверка соединения
        if (test_server_connection(registry_url, 5)) { // Таймаут 5 секунд для быстрой проверки
            std::cout << "[CONFIG] Registry configuration is VALID and reachable" << std::endl;
            return registry_url;
        }
        else {
            std::cout << "[CONFIG] Registry configuration is INVALID - server unreachable" << std::endl;
            return ""; // Возвращаем пустую строку для запуска ручного ввода
        }
    }
    else {
        std::cout << "[CONFIG] No valid configuration found in registry" << std::endl;
        return "";
    }
}

// Функция для извлечения IP из URL
std::string extract_ip_from_url(const std::string& url) {
    size_t start = url.find("://");
    if (start == std::string::npos) return "";
    start += 3;
    size_t end = url.find(':', start);
    if (end == std::string::npos) {
        end = url.find('/', start);
        if (end == std::string::npos) {
            end = url.length();
        }
    }
    return url.substr(start, end - start);
}

// Функция запроса IP у пользователя и дальнейшей валидации
std::string prompt_until_valid_ip() {
    while (true) {
        std::cout << "\n Enter EDR server IP (e.g., 192.168.1.10): ";
        std::string input;
        std::getline(std::cin, input);
        input.erase(0, input.find_first_not_of(" \t"));
        input.erase(input.find_last_not_of(" \t") + 1);

        if (input.empty()) {
            std::cout << "[!] IP cannot be empty." << std::endl;
            continue;
        }

        // Валидация адреса
        int a, b, c, d;
        char dot;
        std::istringstream iss(input);
        if (iss >> a >> dot >> b >> dot >> c >> dot >> d &&
            dot == '.' &&
            a >= 0 && a <= 255 &&
            b >= 0 && b <= 255 &&
            c >= 0 && c <= 255 &&
            d >= 0 && d <= 255 &&
            iss.eof()) {
            return input;
        }
        std::cout << "[!] Invalid IP format. Please try again." << std::endl;
    }
}

// ==================== ФУНКЦИИ ПОДГРУЗКИ IP =======================

//
bool is_ip_malicious(const std::string& ip) {
    std::lock_guard<std::mutex> lock(g_ip_set_mutex);
    bool found = g_malicious_ip_set.find(ip) != g_malicious_ip_set.end();
    std::cout << "[DEBUG] [is_ip_malicious] Checking if IP '" << ip << "' is malicious. Result: " << (found ? "YES" : "NO") << std::endl; 
    return found;
}

bool is_executable_name_malicious_from_otx(const std::string& name) {
    // Приводим имя к нижнему регистру для сопоставления
    std::string lower_name = name;
    std::transform(lower_name.begin(), lower_name.end(), lower_name.begin(), ::tolower);

    std::lock_guard<std::mutex> lock(g_executable_set_mutex);
    bool found = g_malicious_executable_names.find(lower_name) != g_malicious_executable_names.end();
    // std::cout << "[DEBUG] [is_executable_name_malicious_from_otx] Checking '" << name << "' (lower: '" << lower_name << "'), Found: " << found << std::endl; // Для отладки
    return found;
}

//
size_t WriteCallback(void* contents, size_t size, size_t nmemb, std::string* userp) {
    size_t totalSize = size * nmemb;
    userp->append((char*)contents, totalSize);
    return totalSize;
}

// Загрузка списка вредоносных IP и процессов из репозитория AlienVault OTX
bool load_threat_intelligence_from_otx() {
    std::cout << "[OTX] Loading threat intelligence (IPs, Executables) from OTX Pulses API..." << std::endl;

    CURL* curl = create_configured_curl_handle();
    if (!curl) {
        std::cerr << "[OTX] Failed to initialize CURL." << std::endl;
        return false;
    }

    // Устанавливаем URL для получения pulse
    curl_easy_setopt(curl, CURLOPT_URL, OTX_PULSE_API_URL.c_str());

    // Устанавливаем заголовок Authorization
    struct curl_slist* headers = nullptr;
    std::string auth_header = "X-OTX-API-KEY: " + OTX_API_KEY;
    headers = curl_slist_append(headers, auth_header.c_str());
    curl_easy_setopt(curl, CURLOPT_HTTPHEADER, headers);

    // Устанавливаем callback для получения данных
    std::string response_data;
    curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, WriteCallback);
    curl_easy_setopt(curl, CURLOPT_WRITEDATA, &response_data);

    // Выполняем запрос
    CURLcode res = curl_easy_perform(curl);
    long http_code = 0;
    curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &http_code);

    bool success = false;
    if (res != CURLE_OK) {
        std::cerr << "[OTX] CURL error: " << curl_easy_strerror(res) << std::endl;
    }
    else if (http_code != 200) {
        std::cerr << "[OTX] HTTP error: " << http_code << std::endl;
    }
    else {
        try {
            json response_json = json::parse(response_data);
            if (response_json.contains("results") && response_json["results"].is_array()) {
                // Очищаем старые данные
                {
                    std::lock_guard<std::mutex> lock_ip(g_ip_set_mutex);
                    g_malicious_ip_set.clear();
                }
                {
                    std::lock_guard<std::mutex> lock_exec(g_executable_set_mutex);
                    g_malicious_executable_names.clear();
                }

                int ip_count = 0;
                int executable_count = 0;

                for (const auto& pulse : response_json["results"]) {
                    if (pulse.contains("indicators") && pulse["indicators"].is_array()) {
                        for (const auto& indicator : pulse["indicators"]) {
                            if (indicator.contains("type") && indicator["type"].is_string()) {
                                std::string indicator_type = indicator["type"];

                                // Обработка IPv4
                                if (indicator_type == "IPv4") {
                                    if (indicator.contains("indicator") && indicator["indicator"].is_string()) {
                                        std::string ip = indicator["indicator"];
                                        {
                                            std::lock_guard<std::mutex> lock_ip(g_ip_set_mutex);
                                            g_malicious_ip_set.insert(ip);
                                        }
                                        ip_count++;
                                        std::cout << "[OTX] Loaded IP: " << ip << std::endl;
                                    }
                                }
                                // Обработка исполняемых файлов
                                else if (indicator_type == "FilePath" || indicator_type == "FileName" ||
                                    indicator_type == "YARA" || indicator_type == "FileHash-MD5" ||
                                    indicator_type == "FileHash-SHA1" || indicator_type == "FileHash-SHA256") {

                                    if (indicator.contains("indicator") && indicator["indicator"].is_string()) {
                                        std::string filename = indicator["indicator"];

                                        // Извлекаем только имя файла из полного пути
                                        size_t last_slash = filename.find_last_of("\\/");
                                        if (last_slash != std::string::npos) {
                                            filename = filename.substr(last_slash + 1);
                                        }

                                        // Приводим к нижнему регистру для единообразия
                                        std::transform(filename.begin(), filename.end(), filename.begin(), ::tolower);

                                        // Добавляем расширение .exe если его нет
                                        if (filename.size() > 4 && filename.substr(filename.size() - 4) != ".exe") {
                                            filename += ".exe";
                                        }

                                        {
                                            std::lock_guard<std::mutex> lock_exec(g_executable_set_mutex);
                                            g_malicious_executable_names.insert(filename);
                                        }
                                        executable_count++;
                                        std::cout << "[OTX] Loaded executable: " << filename << std::endl;
                                    }
                                }
                            }
                        }
                    }
                }

                // Финальный отчет
                std::cout << "[OTX] Successfully loaded " << ip_count << " malicious IPs and "
                    << executable_count << " malicious executables from OTX." << std::endl;
                success = true;
            }
            else {
                std::cerr << "[OTX] Response does not contain 'results' array." << std::endl;
            }
        }
        catch (const std::exception& e) {
            std::cerr << "[OTX] JSON parse error: " << e.what() << std::endl;
        }
    }
    curl_slist_free_all(headers);
    curl_easy_cleanup(curl);
    return success;
}

// Фоновый поток обновления данных OTX 
void update_otx_loop() {
    while (true) {
        std::this_thread::sleep_for(std::chrono::minutes(20)); // Ждём 20 минут
        std::cout << "[OTX] Scheduled update started." << std::endl;
        if (!load_threat_intelligence_from_otx()) {
            std::cout << "[OTX] Scheduled update failed." << std::endl;
        }
        else {
            std::cout << "[OTX] Scheduled update successful." << std::endl;
        }
    }
}



// ==================== ОСНОВНЫЕ ФУНКЦИИ АГЕНТА ====================

// Функция для отправки данных на сервер
void send_data_to_server(const std::string& data) {
    static bool curl_initialized = false;
    if (!curl_initialized) {
        curl_global_init(CURL_GLOBAL_DEFAULT);
        curl_initialized = true;
    }

    CURL* curl = create_configured_curl_handle();
    if (!curl) return;

    // Формируем URL с HTTPS
    std::string url = g_server_url + "/api/endpoint";
    curl_easy_setopt(curl, CURLOPT_URL, url.c_str());
    curl_easy_setopt(curl, CURLOPT_POSTFIELDS, data.c_str());

    // Устанавливаем заголовки
    struct curl_slist* headers = nullptr;
    headers = curl_slist_append(headers, "Content-Type: application/json");
    headers = curl_slist_append(headers, ("X-Agent-Token: " + AGENT_AUTH_TOKEN).c_str());
    curl_easy_setopt(curl, CURLOPT_HTTPHEADER, headers);

    // Выполнение HTTPS-запроса
    CURLcode res = curl_easy_perform(curl);
    if (res != CURLE_OK)
        std::cerr << "Failed to send data: " << curl_easy_strerror(res) << std::endl;

    curl_slist_free_all(headers); // Освобождаем заголовки
    curl_easy_cleanup(curl); // Очистка
}

// Функция для получения имени компьютера
std::string get_hostname() {
    char hostname[256];
    DWORD size = sizeof(hostname);
    if (GetComputerNameA(hostname, &size)) {
        return std::string(hostname);
    }
    else {
        std::cerr << "Failed to get hostname." << std::endl;
        return "unknown";
    }
}

bool register_agent_on_server(const std::string& hostname) {
    CURL* curl = create_configured_curl_handle();
    if (!curl) {
        std::cerr << "[AGENT] Failed to initialize CURL" << std::endl;
        return false;
    }
     
    std::string url = g_server_url + "/api/register/"; // Новый URL для регистрации
    curl_easy_setopt(curl, CURLOPT_URL, url.c_str());
    curl_easy_setopt(curl, CURLOPT_POST, 1L);

    // Подготовка JSON-данных для отправки
    json registration_data;
    registration_data["hostname"] = hostname;
    registration_data["token"] = AGENT_AUTH_TOKEN;
    std::string post_data = registration_data.dump();
    curl_easy_setopt(curl, CURLOPT_POSTFIELDS, post_data.c_str());

    // Устанавливаем заголовки
    struct curl_slist* headers = nullptr;
    headers = curl_slist_append(headers, "Content-Type: application/json");
    curl_easy_setopt(curl, CURLOPT_HTTPHEADER, headers);

    CURLcode res = curl_easy_perform(curl);
    long http_code = 0;
    curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &http_code);
    std::cout << "[AGENT] Registration request HTTP response code: " << http_code << std::endl;

    bool success = false;
    if (res != CURLE_OK) {
        std::cerr << "[AGENT] Failed to register: " << curl_easy_strerror(res) << std::endl;
    }
    else {
        if (http_code == 201 || http_code == 200) {
            success = true;
        }
        else if (http_code == 403) {
            std::cerr << "[AGENT] Invalid token." << std::endl;
        }
        else {
            std::cerr << "[AGENT] Registration failed with HTTP code: " << http_code << std::endl;
        }
    }

    curl_slist_free_all(headers);
    curl_easy_cleanup(curl);
    return success;
}


// Функция для преобразования WCHAR в std::string
std::string wchar_to_string(const WCHAR* wstr) {
    int size_needed = WideCharToMultiByte(CP_UTF8, 0, wstr, -1, NULL, 0, NULL, NULL);
    std::string str(size_needed, 0);
    WideCharToMultiByte(CP_UTF8, 0, wstr, -1, &str[0], size_needed, NULL, NULL);
    return str;
}

// Функция для мониторинга запущенных процессов
json get_process_activity() {
    json activity_data;
    activity_data["activity_data"] = json::array();
    HANDLE hProcessSnap;
    PROCESSENTRY32 pe32;
    hProcessSnap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (hProcessSnap == INVALID_HANDLE_VALUE) {
        std::cerr << "Failed to take snapshot of processes." << std::endl;
        return activity_data;
    }
    pe32.dwSize = sizeof(PROCESSENTRY32);
    if (!Process32First(hProcessSnap, &pe32)) {
        CloseHandle(hProcessSnap);
        std::cerr << "Failed to retrieve process information." << std::endl;
        return {};
    }
    do {
        std::string process_name = wchar_to_string(pe32.szExeFile);
        DWORD process_id = pe32.th32ProcessID;
        HANDLE hProcess = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, process_id);
        std::string action;
        if (hProcess != NULL) {
            action = "Running";
            CloseHandle(hProcess);
        }
        else {
            action = "Exited";
        }
        activity_data["activity_data"].push_back({
            {"name", process_name},
            {"action", action},
            {"pid", process_id}
            });
    } while (Process32Next(hProcessSnap, &pe32));
    CloseHandle(hProcessSnap);
    return activity_data;
}

// Функция для чтения содержимого файла
std::string read_file(const std::string& path) {
    std::ifstream file(path);
    if (!file.is_open()) return "";
    return std::string((std::istreambuf_iterator<char>(file)),
        std::istreambuf_iterator<char>());
}

// Функция для получения хеша файла
size_t get_file_hash(const std::string& content) {
    return std::hash<std::string>{}(content);
}

// --- ФУНКЦИИ ДЛЯ ПРОВЕРКИ ФАЙЛА HOSTS ---
bool is_line_suspicious_hosts(const std::string& line) {
    std::string trimmed_line = line;
    // Удаляем ведущие и завершающие пробелы/табуляции
    trimmed_line.erase(0, trimmed_line.find_first_not_of(" \t\r\n"));
    trimmed_line.erase(trimmed_line.find_last_not_of(" \t\r\n") + 1);

    // Игнорируем пустые строки и комментарии
    if (trimmed_line.empty() || trimmed_line[0] == '#') {
        return false;
    }

    std::istringstream iss(trimmed_line);
    std::string ip_part, domain_part;
    if (!(iss >> ip_part >> domain_part)) {
        return false;
    }
    if (ip_part != "127.0.0.1" && ip_part != "0.0.0.0" && ip_part != "::1" && ip_part != "::") {
        // Проверяем, не является ли это стандартным localhost-ом
        if (domain_part != "localhost") {
            // Проверим, не содержит ли домен часто используемых системных имен
            // или общих имен, которые могут быть заблокированы вредоносным ПО
            std::vector<std::string> common_system_domains = {
                "microsoft.com", "windowsupdate.com", "login.live.com", "login.microsoftonline.com",
                "adobe.com", "adobe.activate.com", "google.com", "youtube.com", "facebook.com",
                "avast.com", "norton.com", "mcafee.com", "kaspersky.com", "eset.com",
                "symantec.com", "bitdefender.com", "avg.com", "malwarebytes.com",
                "update.microsoft.com", "go.microsoft.com", "www.microsoft.com"
                // Можно добавить больше
            };

            std::string lower_domain = domain_part;
            std::transform(lower_domain.begin(), lower_domain.end(), lower_domain.begin(), ::tolower);

            for (const auto& sys_domain : common_system_domains) {
                if (lower_domain.find(sys_domain) != std::string::npos) {
                    std::cout << "[HOSTS] Suspicious line found: " << line << std::endl;
                    std::cout << "         Redirects system/known domain '" << domain_part << "' to IP '" << ip_part << "'" << std::endl;
                    return true; // Подозрительно
                }
            }
        }
    }
    // Если проверки не прошли, строка не подозрительна
    return false;
}

// Функция для проверки изменений и подозрительного содержимого файла hosts
bool check_hosts_file() {
    const std::string hosts_path = "C:\\Windows\\System32\\drivers\\etc\\hosts";
    std::string current_content = read_file(hosts_path);
    if (current_content.empty()) {
        std::cerr << "[HOSTS] ERROR: Could not read hosts file: " << hosts_path << std::endl;
        // Не считаем это угрозой, агент не может читать файл
        return false;
    }

    size_t current_hash = get_file_hash(current_content);

    // Загрузка начального содержимого при первом вызове
    if (!g_hosts_initial_content_loaded) {
        g_initial_hosts_content = current_content;
        g_initial_hosts_hash = current_hash;
        g_hosts_initial_content_loaded = true;
        std::cout << "[HOSTS] Initial hosts file content loaded and hashed." << std::endl;
        std::istringstream initial_stream(current_content);
        std::string line;
        while (std::getline(initial_stream, line)) {
            if (is_line_suspicious_hosts(line)) {
                std::cout << "[THREAT] ALERT: Suspicious content found in hosts file at startup." << std::endl;
                return true; // Угроза обнаружена в начальном содержимом
            }
        }
        return false; // Начальное содержимое не подозрительно
    }

    // Проверка на изменение содержимого
    bool content_changed = (current_hash != g_initial_hosts_hash);

    if (content_changed) {
        std::cout << "[HOSTS] File content has changed." << std::endl;
        // Обновляем хеш, чтобы следующая проверка была относительно нового состояния
        g_initial_hosts_hash = current_hash;
        g_initial_hosts_content = current_content; // Обновляем и содержимое

        // Теперь проверяем НОВОЕ содержимое на подозрительные строки
        std::istringstream current_stream(current_content);
        std::string line;
        while (std::getline(current_stream, line)) {
            if (is_line_suspicious_hosts(line)) {
                std::cout << "[THREAT] ALERT: Suspicious content found in hosts file after change." << std::endl;
                return true; // Угроза обнаружена в измененном содержимом
            }
        }
        // Если файл изменился, но подозрительных строк не найдено, возвращаем false
        std::cout << "[HOSTS] Content changed, but no suspicious lines detected." << std::endl;
        return false;
    }

    // Содержимое не изменилось, и начальное содержимое уже было проверено
    return false;
}

// ...

std::string extract_filename_from_path(const std::string& path) {
    // Ищем последний слэш или бэкслэш
    size_t last_slash_pos = path.find_last_of("/\\");
    if (last_slash_pos == std::string::npos) {
        // Если слэшей нет, возвращаем весь путь как имя
        return path;
    }
    // Возвращаем часть строки после последнего слэша
    std::string filename = path.substr(last_slash_pos + 1);
    // Убираем кавычки, если они есть (например, "C:\path\file.exe")
    if (filename.size() >= 2 && filename.front() == '"' && filename.back() == '"') {
        filename = filename.substr(1, filename.size() - 2);
    }
    // Приводим к нижнему регистру для сравнения с IoC
    std::transform(filename.begin(), filename.end(), filename.begin(), ::tolower);
    return filename;
}

// Функция для проверки изменений в автозагрузке (HKCU и HKLM)
bool check_startup_registry() {
    //std::cout << "[STARTUP] Checking startup registry keys..." << std::endl; // Для отладки
    // Список ключей для проверки
    std::vector<std::pair<HKEY, std::string>> keys_to_check = {
        {HKEY_CURRENT_USER, "Software\\Microsoft\\Windows\\CurrentVersion\\Run"},
        {HKEY_LOCAL_MACHINE, "Software\\Microsoft\\Windows\\CurrentVersion\\Run"}
    };

    for (const auto& [hKeyRoot, subKey] : keys_to_check) {
        HKEY hKey;
        LONG result = RegOpenKeyExA(hKeyRoot, subKey.c_str(), 0, KEY_READ, &hKey);
        if (result != ERROR_SUCCESS) {
            //std::cout << "[STARTUP] Could not open key: " << subKey << " (Error: " << result << ")" << std::endl; // Для отладки
            continue; // Переходим к следующему ключу
        }

        DWORD index = 0;
        char name[1024];
        DWORD name_size = sizeof(name);
        char value[2048]; // Увеличили размер для длинных путей
        DWORD value_size = sizeof(value);

        while (RegEnumValueA(hKey, index++, name, &name_size, nullptr, nullptr, (LPBYTE)value, &value_size) == ERROR_SUCCESS) {
            std::string value_str(value);
            //std::cout << "[STARTUP] Checking startup entry: " << name << " -> " << value_str << std::endl; // Для отладки

            // Извлекаем имя исполняемого файла из пути
            std::string executable_name = extract_filename_from_path(value_str);

            // Проверяем, является ли имя исполняемого файла подозрительным (через IoC из OTX)
            if (is_executable_name_malicious_from_otx(executable_name)) {
                std::cout << "[THREAT] ALERT: Suspicious startup entry detected!" << std::endl;
                std::cout << "         Entry Name: " << name << std::endl;
                std::cout << "         Executable Path: " << value_str << std::endl;
                std::cout << "         Extracted Executable Name (for IoC check): " << executable_name << std::endl;
                RegCloseKey(hKey);
                return true; // Угроза обнаружена
            }

            // Сбрасываем размеры перед следующей итерацией
            name_size = sizeof(name);
            value_size = sizeof(value);
        }
        RegCloseKey(hKey);
    }
    //std::cout << "[STARTUP] No suspicious startup entries found in checked keys." << std::endl; // Для отладки
    return false; // Угроза не обнаружена
}

// Проверка подозрительных файлов в TEMP (всех пользователей)
bool check_suspicious_temp_files() {
    const std::string base_users_path = "C:\\Users";

    // Проверяем директорию пользователей
    if (!std::filesystem::exists(base_users_path) || !std::filesystem::is_directory(base_users_path)) {
        std::cout << "[TEMP] Base users directory does not exist or is not a directory: " << base_users_path << std::endl;
        return false;
    }

    bool suspicious_found = false;

    try {
        // Итерируемся по поддиректориям в C:\Users
        for (const auto& entry : std::filesystem::directory_iterator(base_users_path)) {
            if (entry.is_directory()) {
                std::string user_dir_name = entry.path().filename().string();

                // Пропускаем системные/специальные папки, если они не являются профилями пользователей
                if (user_dir_name == "Default" || user_dir_name == "Public" || user_dir_name == "Default User" || user_dir_name == "All Users") {
                    //std::cout << "[TEMP] Skipping special directory: " << user_dir_name << std::endl; // Отладка
                    continue;
                }

                // Строим путь к AppData\Local\Temp для этого пользователя
                std::string temp_path = base_users_path + "\\" + user_dir_name + "\\AppData\\Local\\Temp";
                //std::cout << "[TEMP] Scanning directory: " << temp_path << std::endl; // Отладка

                if (!std::filesystem::exists(temp_path) || !std::filesystem::is_directory(temp_path)) {
                    //std::cout << "[TEMP] TEMP directory does not exist or is not a directory for user: " << user_dir_name << std::endl; // Отладка
                    continue; // Переходим к следующему пользователю
                }

                // Ищем .exe файлы в этой директории
                std::string pattern = temp_path;
                if (pattern.back() != '\\' && pattern.back() != '/') pattern += "\\";
                pattern += "*.exe";

                WIN32_FIND_DATAA findData;
                HANDLE hFind = FindFirstFileA(pattern.c_str(), &findData);

                if (hFind == INVALID_HANDLE_VALUE) {
                    //std::cout << "[TEMP] No EXE files found in " << temp_path << " or error accessing." << std::endl; // Отладка
                    continue; // Переходим к следующему пользователю
                }

                FILETIME now;
                GetSystemTimeAsFileTime(&now);
                ULARGE_INTEGER nowUI;
                nowUI.LowPart = now.dwLowDateTime;
                nowUI.HighPart = now.dwHighDateTime;

                do {
                    std::string filename = findData.cFileName;
                    std::string full_path = temp_path + "\\" + filename;
                    //std::cout << "[TEMP] Found EXE: " << full_path << std::endl; // Отладка

                    // Пропускаем системные файлы и точки
                    if (filename == "." || filename == "..") continue;

                    // Проверяем время создания/изменения/доступа (в течение 5 минут)
                    ULARGE_INTEGER createUI, modifyUI, accessUI;
                    createUI.LowPart = findData.ftCreationTime.dwLowDateTime;
                    createUI.HighPart = findData.ftCreationTime.dwHighDateTime;
                    modifyUI.LowPart = findData.ftLastWriteTime.dwLowDateTime;
                    modifyUI.HighPart = findData.ftLastWriteTime.dwHighDateTime;
                    accessUI.LowPart = findData.ftLastAccessTime.dwLowDateTime;
                    accessUI.HighPart = findData.ftLastAccessTime.dwHighDateTime;

                    ULONGLONG diff_create = (nowUI.QuadPart - createUI.QuadPart) / 10000000ULL; // секунды
                    ULONGLONG diff_modify = (nowUI.QuadPart - modifyUI.QuadPart) / 10000000ULL;
                    ULONGLONG diff_access = (nowUI.QuadPart - accessUI.QuadPart) / 10000000ULL;

                    //std::cout << "[TEMP] " << filename
                    //    << " - Created: " << diff_create << "s ago, "
                    //    << "Modified: " << diff_modify << "s ago, "
                    //    << "Accessed: " << diff_access << "s ago" << std::endl; // Отладка

                    // Проверяем, был ли файл создан/изменен/доступен в последние 5 минут (300 секунд)
                    if (diff_create < 300 || diff_modify < 300 || diff_access < 300) {
                        std::cout << "[BEHAVIOR] SUSPICIOUS: Recent EXE in TEMP: " << full_path << std::endl;
                        // Дополнительная проверка: размер файла (маленькие EXE подозрительны)
                        DWORD fileSize = (findData.nFileSizeHigh * (MAXDWORD + 1)) + findData.nFileSizeLow;
                        std::cout << "[TEMP] File size: " << fileSize << " bytes" << std::endl;
                        if (fileSize < 1024 * 1024) { // Меньше 1MB - подозрительно
                            std::cout << "[BEHAVIOR] ALERT: Small EXE file in TEMP: " << full_path
                                << " (" << fileSize << " bytes)" << std::endl;
                        }
                        else { // Файл больше 1MB, но все равно недавний
                            std::cout << "[BEHAVIOR] Suspicious EXE in TEMP (large): " << full_path << std::endl;
                        }
                        suspicious_found = true;
                    }
                } while (FindNextFileA(hFind, &findData));

                FindClose(hFind);
            }
        }
    }
    catch (const std::filesystem::filesystem_error& e) {
        std::cerr << "[TEMP] Filesystem error while scanning TEMP directories: " << e.what() << std::endl;
        // Возвращаем false, если произошла ошибка при доступе к директориям
        return false;
    }

    //std::cout << "[TEMP] Finished scanning all user TEMP directories. Suspicious found: " << (suspicious_found ? "YES" : "NO") << std::endl; // Отладка
    return suspicious_found;
}

// Проверка, запущены ли процессы из TEMP
bool check_processes_from_temp() {
    char tempPath[MAX_PATH];
    if (!GetTempPathA(MAX_PATH, tempPath)) {
        return false;
    }

    HANDLE hProcessSnap;
    PROCESSENTRY32 pe32;
    hProcessSnap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (hProcessSnap == INVALID_HANDLE_VALUE) {
        return false;
    }

    pe32.dwSize = sizeof(PROCESSENTRY32);
    if (!Process32First(hProcessSnap, &pe32)) {
        CloseHandle(hProcessSnap);
        return false;
    }

    bool threat_detected = false;
    do {
        std::string process_name = wchar_to_string(pe32.szExeFile);

        HANDLE hProcess = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, pe32.th32ProcessID);
        if (hProcess) {
            char processPath[MAX_PATH];
            DWORD pathSize = GetModuleFileNameExA(hProcess, NULL, processPath, MAX_PATH);

            if (pathSize > 0) {
                std::string full_path(processPath);
                std::string temp_path_str(tempPath);

                // Приводим к нижнему регистру для сравнения
                std::transform(full_path.begin(), full_path.end(), full_path.begin(), ::tolower);
                std::transform(temp_path_str.begin(), temp_path_str.end(), temp_path_str.begin(), ::tolower);

                // Проверяем, запущен ли процесс из TEMP
                if (full_path.find(temp_path_str) != std::string::npos) {
                    std::cout << "[THREAT] ALERT: Process running from TEMP: " << process_name
                        << " (PID: " << pe32.th32ProcessID << ")" << std::endl;
                    std::cout << "[THREAT] Full path: " << full_path << std::endl;
                    threat_detected = true;
                }
            }
            CloseHandle(hProcess);
        }
    } while (Process32Next(hProcessSnap, &pe32));

    CloseHandle(hProcessSnap);
    return threat_detected;
}

// Функция для отладки - выводит все текущие соединения (ОТЛАДКА)
/*
void debug_current_connections() {
    std::cout << "\n=== CURRENT CONNECTIONS DEBUG ===" << std::endl;

    // TCP соединения
    PMIB_TCPTABLE_OWNER_PID tcp_table = nullptr;
    ULONG size = 0;

    if (GetExtendedTcpTable(nullptr, &size, FALSE, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0) == ERROR_INSUFFICIENT_BUFFER) {
        tcp_table = (PMIB_TCPTABLE_OWNER_PID)malloc(size);
        if (tcp_table && GetExtendedTcpTable(tcp_table, &size, FALSE, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0) == NO_ERROR) {
            std::cout << "TCP Connections (" << tcp_table->dwNumEntries << "):" << std::endl;
            for (DWORD i = 0; i < tcp_table->dwNumEntries; ++i) {
                MIB_TCPROW_OWNER_PID& row = tcp_table->table[i];

                in_addr local_addr, remote_addr;
                local_addr.S_un.S_addr = row.dwLocalAddr;
                remote_addr.S_un.S_addr = row.dwRemoteAddr;

                char local_ip[INET_ADDRSTRLEN], remote_ip[INET_ADDRSTRLEN];
                inet_ntop(AF_INET, &local_addr, local_ip, INET_ADDRSTRLEN);
                inet_ntop(AF_INET, &remote_addr, remote_ip, INET_ADDRSTRLEN);

                std::cout << "  " << local_ip << ":" << ntohs((USHORT)row.dwLocalPort)
                    << " -> " << remote_ip << ":" << ntohs((USHORT)row.dwRemotePort)
                    << " State: " << row.dwState << " PID: " << row.dwOwningPid << std::endl;
            }
        }
        if (tcp_table) free(tcp_table);
    }

    // UDP соединения
    PMIB_UDPTABLE_OWNER_PID udp_table = nullptr;
    size = 0;

    if (GetExtendedUdpTable(nullptr, &size, FALSE, AF_INET, UDP_TABLE_OWNER_PID, 0) == ERROR_INSUFFICIENT_BUFFER) {
        udp_table = (PMIB_UDPTABLE_OWNER_PID)malloc(size);
        if (udp_table && GetExtendedUdpTable(udp_table, &size, FALSE, AF_INET, UDP_TABLE_OWNER_PID, 0) == NO_ERROR) {
            std::cout << "UDP Connections (" << udp_table->dwNumEntries << "):" << std::endl;
            for (DWORD i = 0; i < udp_table->dwNumEntries; ++i) {
                MIB_UDPROW_OWNER_PID& row = udp_table->table[i];

                in_addr local_addr;
                local_addr.S_un.S_addr = row.dwLocalAddr;

                char local_ip[INET_ADDRSTRLEN];
                inet_ntop(AF_INET, &local_addr, local_ip, INET_ADDRSTRLEN);

                std::cout << "  " << local_ip << ":" << ntohs((USHORT)row.dwLocalPort)
                    << " PID: " << row.dwOwningPid << std::endl;
            }
        }
        if (udp_table) free(udp_table);
    }

    std::cout << "=== END CONNECTIONS DEBUG ===\n" << std::endl;
}
*/

// Обнаружение соединений с известными вредоносными IP
bool detect_malicious_ip_connection() {
    bool threat_detected = false;

    // Проверка TCP-соединений
    PMIB_TCPTABLE_OWNER_PID tcp_table = nullptr;
    ULONG size = 0;

    if (GetExtendedTcpTable(nullptr, &size, FALSE, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0) == ERROR_INSUFFICIENT_BUFFER) {
        tcp_table = (PMIB_TCPTABLE_OWNER_PID)malloc(size);
        if (tcp_table && GetExtendedTcpTable(tcp_table, &size, FALSE, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0) == NO_ERROR) {
            for (DWORD i = 0; i < tcp_table->dwNumEntries; ++i) {
                MIB_TCPROW_OWNER_PID& row = tcp_table->table[i];

                // Проверяем все активные соединения, кроме Listen
                if (row.dwState != MIB_TCP_STATE_LISTEN && row.dwState != MIB_TCP_STATE_CLOSE_WAIT) {
                    in_addr remote_addr;
                    remote_addr.S_un.S_addr = row.dwRemoteAddr; // Уже в сетевом порядке

                    char remote_ip_str[INET_ADDRSTRLEN];
                    const char* result = inet_ntop(AF_INET, &remote_addr, remote_ip_str, INET_ADDRSTRLEN);

                    if (result != nullptr) {
                        std::string remote_ip = std::string(remote_ip_str);

                        // Пропускаем локальные и служебные адреса
                        if (remote_ip == "0.0.0.0" || remote_ip == "127.0.0.1" ||
                            remote_ip.find("169.254") == 0 || remote_ip.find("255.") == 0) { 
                            continue;
                        }

                        // Детальный вывод для отладки
                        std::cout << "[DEBUG] [detect_malicious_ip_connection] TCP Connection - Remote: " << remote_ip
                            << " State: " << row.dwState
                            << " LocalPort: " << ntohs(static_cast<u_short>(row.dwLocalPort))
                            << " RemotePort: " << ntohs(static_cast<u_short>(row.dwRemotePort))
                            << std::endl;

                        if (is_ip_malicious(remote_ip)) {
                            std::cout << "[THREAT] ALERT: TCP Connection to KNOWN MALICIOUS IP: " << remote_ip
                                << " (State: " << row.dwState
                                << ", Port: " << ntohs(static_cast<u_short>(row.dwRemotePort))
                                << ")" << std::endl;
                            threat_detected = true;
                            break;
                        }
                    }
                }
            }
        }
        if (tcp_table) free(tcp_table);
    }

    // Если уже нашли угрозу в TCP, возвращаем true
    if (threat_detected) return true;

    // Проверка UDP соединений
    PMIB_UDPTABLE_OWNER_PID udp_table = nullptr;
    size = 0;

    if (GetExtendedUdpTable(nullptr, &size, FALSE, AF_INET, UDP_TABLE_OWNER_PID, 0) == ERROR_INSUFFICIENT_BUFFER) {
        udp_table = (PMIB_UDPTABLE_OWNER_PID)malloc(size);
        if (udp_table && GetExtendedUdpTable(udp_table, &size, FALSE, AF_INET, UDP_TABLE_OWNER_PID, 0) == NO_ERROR) {
            for (DWORD i = 0; i < udp_table->dwNumEntries; ++i) {
                MIB_UDPROW_OWNER_PID& row = udp_table->table[i];

                in_addr local_addr;
                local_addr.S_un.S_addr = row.dwLocalAddr;

                char local_ip_str[INET_ADDRSTRLEN];
                if (inet_ntop(AF_INET, &local_addr, local_ip_str, INET_ADDRSTRLEN) != nullptr) {
                    std::string local_ip = std::string(local_ip_str);

                    // Для UDP проверяем локальные адреса, которые могут указывать на исходящие соединения
                    if (local_ip != "0.0.0.0" && local_ip != "127.0.0.1") {
                        std::cout << "[DEBUG] [detect_malicious_ip_connection] UDP Connection - Local: " << local_ip
                            << " Port: " << ntohs(static_cast<u_short>(row.dwLocalPort))
                            << " PID: " << row.dwOwningPid << std::endl;
                    }
                }
            }
        }
        if (udp_table) free(udp_table);
    }

    return threat_detected;
}

// Обнаружение вредоносных имен процессов из OTX
bool detect_malicious_processes_by_name_from_otx() {
    json activity_data = get_process_activity();
    if (activity_data.contains("activity_data") && activity_data["activity_data"].is_array()) {
        for (const auto& entry : activity_data["activity_data"]) {
            if (entry.contains("name") && entry["name"].is_string()) {
                std::string process_name = entry["name"];
                // Убираем null-терминатор, если он есть (WinAPI может добавить)
                if (!process_name.empty() && process_name.back() == '\0') {
                    process_name.pop_back();
                }
                // Убираем путь, оставляем только имя файла
                size_t last_slash = process_name.find_last_of("\\/");
                if (last_slash != std::string::npos) {
                    process_name = process_name.substr(last_slash + 1);
                }

                // Проверяем, есть ли имя процесса в списке из OTX
                if (is_executable_name_malicious_from_otx(process_name)) {
                    std::cout << "[THREAT] ALERT: Malicious process detected (from OTX IoC): " << process_name << std::endl;
                    return true; // Угроза обнаружена
                }
            }
        }
    }
    return false; // Угроза не обнаружена
}

// Обнаружение DDoS атаки
bool detect_ddos_attack() {
    PMIB_TCPTABLE_OWNER_PID tcp_table = nullptr;
    ULONG size = 0;

    if (GetExtendedTcpTable(nullptr, &size, FALSE, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0) != ERROR_INSUFFICIENT_BUFFER) {
        return false; 
    }

    tcp_table = (PMIB_TCPTABLE_OWNER_PID)malloc(size);
    if (!tcp_table) return false;

    if (GetExtendedTcpTable(tcp_table, &size, FALSE, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0) == NO_ERROR) {
        auto now = std::chrono::system_clock::now();
        int new_connections = 0;

        // Генерируем идентификаторы соединений для текущего цикла
        std::unordered_set<std::string> current_cycle_connection_ids;
        for (DWORD i = 0; i < tcp_table->dwNumEntries; ++i) {
            MIB_TCPROW_OWNER_PID& row = tcp_table->table[i];

            if (row.dwState == MIB_TCP_STATE_ESTAB || row.dwState == MIB_TCP_STATE_SYN_SENT) {
                in_addr local_addr, remote_addr;
                local_addr.S_un.S_addr = row.dwLocalAddr;
                remote_addr.S_un.S_addr = row.dwRemoteAddr;

                char local_ip_str[INET_ADDRSTRLEN];
                char remote_ip_str[INET_ADDRSTRLEN];
                inet_ntop(AF_INET, &local_addr, local_ip_str, INET_ADDRSTRLEN);
                inet_ntop(AF_INET, &remote_addr, remote_ip_str, INET_ADDRSTRLEN);

                std::string local_ip = std::string(local_ip_str);
                std::string remote_ip = std::string(remote_ip_str);
                DWORD local_port = ntohs(static_cast<u_short>(row.dwLocalPort));
                DWORD remote_port = ntohs(static_cast<u_short>(row.dwRemotePort));

                // Пропускаем локальные и служебные адреса
                if (local_ip == "0.0.0.0" || local_ip == "127.0.0.1" ||
                    local_ip.find("169.254") == 0 || local_ip.find("255.") == 0) {
                    continue;
                }

                // Пропускаем соединения с IP-адресом сервера EDR
                if (remote_ip == extract_ip_from_url(g_server_url)) {
                    continue;
                }

                // Создаём уникальный идентификатор соединения (LocalIP:LocalPort -> RemoteIP:RemotePort)
                std::string conn_id = local_ip + ":" + std::to_string(local_port) + "->" + remote_ip + ":" + std::to_string(remote_port);
                current_cycle_connection_ids.insert(conn_id);
            }
        }

        
        {
            std::lock_guard<std::mutex> lock(timestamp_mutex); // Блокировка для работы с разделяемыми данными

            // 1. Сначала очистим старые записи из recent_connections (старше WINDOW_SIZE)
            auto cutoff_time = now - std::chrono::seconds(WINDOW_SIZE);
            for (auto it = recent_connections.begin(); it != recent_connections.end();) {
                if (it->second < cutoff_time) {
                    it = recent_connections.erase(it); // erase возвращает итератор на следующий элемент
                }
                else {
                    ++it;
                }
            }

            // 2. Теперь проверим, какие соединения из текущего цикла являются "новыми"
            for (const auto& conn_id : current_cycle_connection_ids) {
                if (recent_connections.find(conn_id) == recent_connections.end()) {
                    // Это новое соединение, которого не было в предыдущих циклах в пределах окна
                    new_connections++;
                    // Запоминаем его ID и время первого обнаружения
                    recent_connections[conn_id] = now;
                }
            }
        } // Отпускаем блокировку

        // Логируем текущее состояние
        std::cout << "[DDoS] New connections this cycle: " << new_connections
            << " | Total unique connections in last " << WINDOW_SIZE << " sec: " << recent_connections.size()
            << " | Threshold: " << THRESHOLD_CONNECTIONS << std::endl;

        // Проверяем превышение порога
        if (new_connections > THRESHOLD_CONNECTIONS) {
            std::cout << "[DDoS] ALERT: Excessive outgoing connections detected ("
                << new_connections << " > " << THRESHOLD_CONNECTIONS << ")" << std::endl;
            free(tcp_table);
            return true;
        }
    }

    free(tcp_table);
    return false;
}

// Путь к директории для файлов-приманок
namespace fs = std::filesystem;
const std::string TRAP_DIR = "C:\\TrapFiles\\";
std::vector<std::pair<std::string, size_t>> trap_files_hashes;

// Создание фейковых файлов
void create_trap_files() {
    if (!fs::exists(TRAP_DIR)) {
        fs::create_directory(TRAP_DIR);
    }
    std::vector<std::string> trap_files = {
        "secret_passwords.txt",
        "financial_data.xlsx",
        "private_photos.zip",
        "confidential_report.docx"
    };
    for (const auto& filename : trap_files) {
        std::string full_path = TRAP_DIR + filename;
        if (!fs::exists(full_path)) {
            std::ofstream file(full_path);
            if (file.is_open()) {
                file << "This is a decoy file. Do not modify or encrypt it.";
                file.close();
            }
        }
    }
}

// Инициализация хешей файлов
void initialize_trap_hashes() {
    trap_files_hashes.clear();
    for (const auto& entry : fs::directory_iterator(TRAP_DIR)) {
        std::string content = read_file(entry.path().string());
        trap_files_hashes.emplace_back(entry.path().string(), get_file_hash(content));
    }
}

// Обнаружение ransomware
bool check_for_ransomware(DWORD* malicious_pid = nullptr) {
    for (auto& [path, hash] : trap_files_hashes) {
        std::string content = read_file(path);
        size_t current_hash = get_file_hash(content);
        if (current_hash != hash) {
            std::cout << "[RANSOMWARE] File modified: " << path << std::endl;
            HANDLE hSnapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
            if (hSnapshot == INVALID_HANDLE_VALUE) continue;
            PROCESSENTRY32 pe{};
            pe.dwSize = sizeof(PROCESSENTRY32);
            if (Process32First(hSnapshot, &pe)) {
                do {
                    HANDLE hProcess = OpenProcess(PROCESS_QUERY_INFORMATION, FALSE, pe.th32ProcessID);
                    if (hProcess) {
                        CloseHandle(hProcess);
                        if (malicious_pid) *malicious_pid = pe.th32ProcessID;
                        CloseHandle(hSnapshot);
                        return true;
                    }
                } while (Process32Next(hSnapshot, &pe));
            }
            CloseHandle(hSnapshot);
        }
    }
    return false;
}

// ==================== ФУНКЦИИ ДЛЯ УПРАВЛЕНИЯ ИНТЕРФЕЙСАМИ ====================
// Правильная функция преобразования WCHAR в std::string
std::string wchar_to_ansi_string(const WCHAR* wstr) {
    if (!wstr) {
        return "";
    }

    // Используем ANSI кодировку вместо UTF-8 для совместимости с Windows
    int size_needed = WideCharToMultiByte(
        CP_ACP,           // ANSI code page (системная кодовая страница)
        0,                // Флаги
        wstr,             // Исходная строка
        -1,               // Длина (-1 для null-terminated)
        NULL,             // Буфер назначения (NULL для расчета размера)
        0,                // Размер буфера назначения
        NULL, NULL        // Символы по умолчанию
    );

    if (size_needed <= 0) {
        return "";
    }

    std::vector<char> buffer(size_needed);

    int result = WideCharToMultiByte(
        CP_ACP, 0, wstr, -1,
        buffer.data(), size_needed,
        NULL, NULL
    );

    if (result <= 0) {
        return "";
    }

    return std::string(buffer.data());
}

// Альтернативная функция с отладочным выводом
std::string wchar_to_correct_string(const WCHAR* wstr) {
    if (!wstr) {
        return "";
    }

    // Пробуем несколько кодировок
    std::vector<std::pair<UINT, std::string>> encodings = {
        {CP_ACP, "ANSI"},
        {CP_UTF8, "UTF-8"},
        {CP_OEMCP, "OEM"},
        {1251, "Windows-1251"}
    };

    for (const auto& encoding : encodings) {
        int size_needed = WideCharToMultiByte(
            encoding.first, 0, wstr, -1, NULL, 0, NULL, NULL
        );

        if (size_needed > 0) {
            std::vector<char> buffer(size_needed);
            int result = WideCharToMultiByte(
                encoding.first, 0, wstr, -1,
                buffer.data(), size_needed, NULL, NULL
            );

            if (result > 0) {
                std::string result_str(buffer.data());
                std::cout << "[ENCODING] Success with " << encoding.second
                    << ": '" << result_str << "'" << std::endl;
                return result_str;
            }
        }
    }

    return "";
}

// Функция для получения правильного имени интерфейса
std::string get_interface_name_to_server() {
    SOCKET sock = socket(AF_INET, SOCK_DGRAM, 0);
    if (sock == INVALID_SOCKET) {
        std::cout << "[INTERFACE_DBG] Socket creation failed" << std::endl;
        return "";
    }

    sockaddr_in serverAddr;
    serverAddr.sin_family = AF_INET;
    serverAddr.sin_port = htons(8000);
    std::string server_ip_str = extract_ip_from_url(g_server_url);
    const char* SERVER_IP_TO_CHECK = server_ip_str.c_str();
    inet_pton(AF_INET, SERVER_IP_TO_CHECK, &serverAddr.sin_addr);

    std::cout << "[INTERFACE_DBG] Attempting to connect to server at " << SERVER_IP_TO_CHECK << ":8000" << std::endl;

    if (connect(sock, (sockaddr*)&serverAddr, sizeof(serverAddr)) != 0) {
        std::cout << "[INTERFACE_DBG] Connect to server failed. WSAError: " << WSAGetLastError() << std::endl;
        closesocket(sock);
        return "";
    }
    std::cout << "[INTERFACE_DBG] Connected to server successfully" << std::endl;

    sockaddr_in localAddr;
    int addrLen = sizeof(localAddr);
    if (getsockname(sock, (sockaddr*)&localAddr, &addrLen) != 0) {
        std::cout << "[INTERFACE_DBG] getsockname failed. WSAError: " << WSAGetLastError() << std::endl;
        closesocket(sock);
        return "";
    }

    char localIP[INET_ADDRSTRLEN];
    inet_ntop(AF_INET, &localAddr.sin_addr, localIP, INET_ADDRSTRLEN);
    std::cout << "[INTERFACE_DBG] Local IP used for server connection: " << localIP << std::endl;
    closesocket(sock);

    // Получаем информацию об адаптерах
    PIP_ADAPTER_ADDRESSES pAddresses = nullptr;
    ULONG outBufLen = 0;
    DWORD dwRetVal = 0;

    dwRetVal = GetAdaptersAddresses(AF_INET, GAA_FLAG_INCLUDE_PREFIX, NULL, pAddresses, &outBufLen);
    if (dwRetVal == ERROR_BUFFER_OVERFLOW) {
        pAddresses = (PIP_ADAPTER_ADDRESSES)malloc(outBufLen);
        if (pAddresses) {
            dwRetVal = GetAdaptersAddresses(AF_INET, GAA_FLAG_INCLUDE_PREFIX, NULL, pAddresses, &outBufLen);
            if (dwRetVal == NO_ERROR) {
                PIP_ADAPTER_ADDRESSES pCurrAddresses = pAddresses;
                while (pCurrAddresses) {
                    std::cout << "[INTERFACE_DBG] Checking Adapter Index: " << pCurrAddresses->IfIndex << std::endl;
                    std::wcout << L"[INTERFACE_DBG] Adapter Name (raw): " << pCurrAddresses->FriendlyName << std::endl;

                    // Проверяем активные Ethernet/Wi-Fi адаптеры
                    if (pCurrAddresses->OperStatus == IfOperStatusUp &&
                        (pCurrAddresses->IfType == IF_TYPE_IEEE80211 ||
                            pCurrAddresses->IfType == IF_TYPE_ETHERNET_CSMACD)) {

                        PIP_ADAPTER_UNICAST_ADDRESS pUnicast = pCurrAddresses->FirstUnicastAddress;
                        while (pUnicast) {
                            if (pUnicast->Address.lpSockaddr->sa_family == AF_INET) {
                                sockaddr_in* sa_in = (sockaddr_in*)pUnicast->Address.lpSockaddr;
                                char ipStr[INET_ADDRSTRLEN];
                                inet_ntop(AF_INET, &(sa_in->sin_addr), ipStr, INET_ADDRSTRLEN);

                                if (strcmp(ipStr, localIP) == 0) {
                                    // Нашли интерфейс с нужным IP
                                    std::cout << "[INTERFACE_DBG] MATCH FOUND!" << std::endl;

                                    // Пробуем разные методы преобразования
                                    std::string interfaceName = wchar_to_ansi_string(pCurrAddresses->FriendlyName);

                                    // Если ANSI не сработал, пробуем другие кодировки
                                    if (interfaceName.empty() || interfaceName.find("?") != std::string::npos) {
                                        interfaceName = wchar_to_correct_string(pCurrAddresses->FriendlyName);
                                    }

                                    free(pAddresses);
                                    std::cout << "[INTERFACE_DBG] Final interface name: '" << interfaceName << "'" << std::endl;
                                    return interfaceName;
                                }
                            }
                            pUnicast = pUnicast->Next;
                        }
                    }
                    pCurrAddresses = pCurrAddresses->Next;
                }
            }
            free(pAddresses);
        }
    }

    std::cout << "[INTERFACE_DBG] Could not determine server interface NAME" << std::endl;
    return "";
}

// Функция для получения списка всех интерфейсов (для отладки)
/*void list_all_interfaces() {
    std::cout << "\n=== LISTING ALL INTERFACES ===" << std::endl;

    PIP_ADAPTER_ADDRESSES pAddresses = nullptr;
    ULONG outBufLen = 0;
    DWORD dwRetVal = GetAdaptersAddresses(AF_INET, GAA_FLAG_INCLUDE_PREFIX, NULL, pAddresses, &outBufLen);

    if (dwRetVal == ERROR_BUFFER_OVERFLOW) {
        pAddresses = (PIP_ADAPTER_ADDRESSES)malloc(outBufLen);
        if (pAddresses) {
            dwRetVal = GetAdaptersAddresses(AF_INET, GAA_FLAG_INCLUDE_PREFIX, NULL, pAddresses, &outBufLen);
            if (dwRetVal == NO_ERROR) {
                PIP_ADAPTER_ADDRESSES pCurrAddresses = pAddresses;
                int count = 0;

                while (pCurrAddresses) {
                    count++;
                    std::cout << "\n--- Interface #" << count << " ---" << std::endl;
                    std::cout << "Index: " << pCurrAddresses->IfIndex << std::endl;
                    std::wcout << "FriendlyName: " << pCurrAddresses->FriendlyName << std::endl;
                    std::wcout << "Description: " << pCurrAddresses->Description << std::endl;
                    std::cout << "Type: " << pCurrAddresses->IfType << std::endl;
                    std::cout << "Status: " << pCurrAddresses->OperStatus << std::endl;

                    // Преобразуем имя
                    std::string name_ansi = wchar_to_ansi_string(pCurrAddresses->FriendlyName);
                    std::cout << "Name (ANSI): '" << name_ansi << "'" << std::endl;

                    // Выводим IP адреса
                    PIP_ADAPTER_UNICAST_ADDRESS pUnicast = pCurrAddresses->FirstUnicastAddress;
                    while (pUnicast) {
                        if (pUnicast->Address.lpSockaddr->sa_family == AF_INET) {
                            sockaddr_in* sa_in = (sockaddr_in*)pUnicast->Address.lpSockaddr;
                            char ipStr[INET_ADDRSTRLEN];
                            inet_ntop(AF_INET, &(sa_in->sin_addr), ipStr, INET_ADDRSTRLEN);
                            std::cout << "  IP: " << ipStr << std::endl;
                        }
                        pUnicast = pUnicast->Next;
                    }

                    pCurrAddresses = pCurrAddresses->Next;
                }
            }
            free(pAddresses);
        }
    }
    std::cout << "=== END INTERFACE LIST ===\n" << std::endl;
}
*/

// Функция для выполнения netsh команд
bool execute_netsh_command(const std::string& command) {
    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    ZeroMemory(&si, sizeof(si));
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESHOWWINDOW;
    si.wShowWindow = SW_HIDE;

    ZeroMemory(&pi, sizeof(pi));

    char* cmd = _strdup(("cmd.exe /C " + command).c_str());
    if (!cmd) {
        std::cerr << "[NETSH] Failed to allocate command string" << std::endl;
        return false;
    }

    bool success = false;
    if (CreateProcessA(NULL, cmd, NULL, NULL, FALSE, CREATE_NO_WINDOW, NULL, NULL, &si, &pi)) {
        WaitForSingleObject(pi.hProcess, 10000); // Ждем до 10 секунд
        DWORD exitCode;
        if (GetExitCodeProcess(pi.hProcess, &exitCode)) {
            if (exitCode == 0) {
                std::cout << "[NETSH] Command executed successfully" << std::endl;
                success = true;
            }
            else {
                std::cout << "[NETSMH] Command failed with exit code: " << exitCode << std::endl;

                // Попробуем получить вывод ошибки
                std::cout << "[NETSH] Try running manually in cmd as Administrator: " << command << std::endl;
            }
        }
        CloseHandle(pi.hProcess);
        CloseHandle(pi.hThread);
    }
    else {
        DWORD error = GetLastError();
        std::cout << "[NETSH] CreateProcessA failed. GetLastError: " << error << std::endl;
    }

    free(cmd);
    return success;
}

// Функция отключения интерфейса
bool disable_server_interface() {
    std::cout << "[DISABLE] Attempting to disable server interface..." << std::endl;
    if (g_server_interface_name.empty()) {
        g_server_interface_name = get_interface_name_to_server();
        if (g_server_interface_name.empty()) {
            std::cout << "[DISABLE] Could not determine interface name" << std::endl;
            return false;
        }
        std::cout << "[DISABLE] Cached interface name: '" << g_server_interface_name << "'" << std::endl;
    }

    std::string command_str = "netsh interface set interface name=\"" + g_server_interface_name + "\" admin=disable";
    std::cout << "[DISABLE] Executing: " << command_str << std::endl;
    return execute_netsh_command(command_str);
}

// Функция включения интерфейса
bool enable_server_interface() {
    std::cout << "[ENABLE] Attempting to enable server interface..." << std::endl;
    if (g_server_interface_name.empty()) {
        // Если по какой-то причине не сохранили — попробуем определить заново
        g_server_interface_name = get_interface_name_to_server();
        if (g_server_interface_name.empty()) {
            std::cout << "[ENABLE] Could not determine interface name" << std::endl;
            return false;
        }
        std::cout << "[ENABLE] Recovered interface name: '" << g_server_interface_name << "'" << std::endl;
    }

    std::string command_str = "netsh interface set interface name=\"" + g_server_interface_name + "\" admin=enable";
    std::cout << "[ENABLE] Executing: " << command_str << std::endl;
    return execute_netsh_command(command_str);
}


// === ФУНКЦИИ ДЛЯ РАБОТЫ С КОМАНДАМИ СЕРВЕРА ===

// Функция подтверждения выполнения команды на сервере
void confirm_command_on_server(int command_id) {
    CURL* curl = create_configured_curl_handle();
    if (!curl) return;

    // Формируем URL с HTTPS
    std::string url = g_server_url + "/api/commands/" + std::to_string(command_id) + "/confirm/";
    curl_easy_setopt(curl, CURLOPT_URL, url.c_str());
    curl_easy_setopt(curl, CURLOPT_POST, 1L);
    curl_easy_setopt(curl, CURLOPT_POSTFIELDS, "");

    // Добавляем заголовок аутентификации
    struct curl_slist* headers = nullptr;
    headers = curl_slist_append(headers, ("X-Agent-Token: " + AGENT_AUTH_TOKEN).c_str());
    curl_easy_setopt(curl, CURLOPT_HTTPHEADER, headers);

    CURLcode res = curl_easy_perform(curl);
    long http_code = 0;
    curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &http_code);
    std::cout << "[AGENT] Confirm command HTTP response code: " << http_code << std::endl;

    if (res != CURLE_OK) {
        std::cerr << "[AGENT] Failed to confirm command: " << curl_easy_strerror(res) << std::endl;
    }
    else if (http_code != 200) {
        std::cout << "[AGENT] Command confirmation failed with HTTP code: " << http_code << std::endl;
    }

    curl_slist_free_all(headers);
    curl_easy_cleanup(curl);
}

// Функция выполнения команды
bool execute_command(const std::string& command_type, int command_id) {
    std::cout << "[DEBUG] Command type received: " << command_type << " (ID: " << command_id << ")" << std::endl;
    try {
        if (command_type == "ISOLATE") {
            std::cout << "[AGENT] Executing ISOLATE command." << std::endl;
            // Устанавливаем состояние изоляции ДО попытки отключения интерфейса
            g_is_isolated_state = true;
            std::cout << "[AGENT] Isolation state set to true." << std::endl;

            // Пытаемся отключить интерфейс
            bool interface_res = disable_server_interface();
            if (!interface_res) {
                std::cout << "[AGENT] WARNING: ISOLATE command logic executed, but interface disable failed." << std::endl;
            }
            else {
                std::cout << "[AGENT] ISOLATE command executed successfully (interface disabled)." << std::endl;
            }

            // ВСЕГДА подтверждаем выполнение команды, независимо от результата интерфейса
            std::cout << "[AGENT] Sending confirmation for ISOLATE command (ID: " << command_id << ")." << std::endl;
            confirm_command_on_server(command_id); 
            // Очищаем буфер DDoS при изоляции
            {
                std::lock_guard<std::mutex> lock(timestamp_mutex);
                connection_timestamps.clear();
            }
            // Возвращаем результат попытки отключения интерфейса
            return interface_res;
        }
        else if (command_type == "UNISOLATE") {
            std::cout << "[AGENT] Executing UNISOLATE command." << std::endl;
            // Пытаемся включить интерфейс
            bool interface_res = enable_server_interface();
            if (!interface_res) {
                std::cout << "[AGENT] WARNING: Attempt to enable interface failed during UNISOLATE." << std::endl;
            }
            else {
                std::cout << "[AGENT] UNISOLATE command executed successfully (interface enabled)." << std::endl;
            }

            // Сбрасываем флаг изоляции при попытке включения интерфейса
            g_is_isolated_state = false; // агент считает себя деизолированным и может вернуться к нормальному циклу
            std::cout << "[AGENT] Isolation state set to false." << std::endl;

            // При выходе из изоляции, "обнуляем" начальное состояние hosts файла
            // Это заставит check_hosts_file() перепроверить файл при следующем цикле
            g_hosts_initial_content_loaded = false;

            // ВСЕГДА подтверждаем выполнение команды, независимо от результата интерфейса
            std::cout << "[AGENT] Sending confirmation for UNISOLATE command (ID: " << command_id << ")." << std::endl;
            confirm_command_on_server(command_id); // Отправляем подтверждение
            // Очищаем буфер DDoS при выходе из изоляции
            {
                std::lock_guard<std::mutex> lock(timestamp_mutex);
                connection_timestamps.clear();
            }
            // Возвращаем результат попытки включения интерфейса
            return interface_res;
        }
        std::cerr << "[AGENT] Unknown command type: " << command_type << std::endl;
        return false;
    }
    catch (const std::exception& e) {
        std::cerr << "[AGENT] Exception in execute_command: " << e.what() << std::endl;
        confirm_command_on_server(command_id); // Подтверждаем, чтобы сервер не ждал
        return false;
    }
    catch (...) {
        std::cerr << "[AGENT] Unknown exception in execute_command" << std::endl;
        confirm_command_on_server(command_id);
        return false;
    }
}

// Функция мониторинга трафика
bool detect_high_outgoing_traffic() {
    static ULONGLONG last_out_bytes = 0;
    static ULONGLONG last_in_bytes = 0;
    static auto last_time = std::chrono::steady_clock::now();
    static int consecutive_high_out_traffic = 0;

    // === ОТЛАДКА: Вывод всех сетевых интерфейсов и их счётчиков ===
    std::cout << "[DEBUG_TRAFFIC] === DEBUG: Enumerating all network interfaces ===" << std::endl;
    PIP_ADAPTER_ADDRESSES pAddresses = nullptr;
    ULONG outBufLen = 0;
    DWORD dwRetVal = GetAdaptersAddresses(AF_INET, GAA_FLAG_INCLUDE_PREFIX, NULL, pAddresses, &outBufLen);
    if (dwRetVal == ERROR_BUFFER_OVERFLOW) {
        pAddresses = (PIP_ADAPTER_ADDRESSES)malloc(outBufLen);
        if (pAddresses) {
            dwRetVal = GetAdaptersAddresses(AF_INET, GAA_FLAG_INCLUDE_PREFIX, NULL, pAddresses, &outBufLen);
        }
    }
    if (dwRetVal == NO_ERROR && pAddresses) {
        PIP_ADAPTER_ADDRESSES pCurrAddresses = pAddresses;
        while (pCurrAddresses) {
            // Выводим информацию о каждом интерфейсе
            std::string friendlyName = wchar_to_ansi_string(pCurrAddresses->FriendlyName);
            std::cout << "[DEBUG_TRAFFIC] Interface: " << friendlyName
                << " | Type: " << pCurrAddresses->IfType
                << " | Status: " << pCurrAddresses->OperStatus
                << " | Loopback: " << (pCurrAddresses->IfType == IF_TYPE_SOFTWARE_LOOPBACK ? "YES" : "NO")
                << std::endl;

            // Выводим счётчики из MIB_IF_ROW2 (так же, как в основной функции)
            MIB_IF_ROW2 ifRow = { 0 };
            ifRow.InterfaceIndex = pCurrAddresses->IfIndex;
            if (GetIfEntry2(&ifRow) == NO_ERROR) {
                std::cout << "[DEBUG_TRAFFIC]   -> OutOctets: " << ifRow.OutOctets
                    << " | InOctets: " << ifRow.InOctets
                    << " | Physical: " << (ifRow.InterfaceAndOperStatusFlags.HardwareInterface ? "YES" : "NO")
                    << " | Connected: " << (ifRow.InterfaceAndOperStatusFlags.ConnectorPresent ? "YES" : "NO")
                    << std::endl;
            }
            else {
                std::cout << "[DEBUG_TRAFFIC]   -> GetIfEntry2 failed for this interface." << std::endl;
            }
            pCurrAddresses = pCurrAddresses->Next;
        }
        free(pAddresses);
    }
    else {
        std::cout << "[DEBUG_TRAFFIC] Failed to get adapter addresses." << std::endl;
    }
    std::cout << "[DEBUG_TRAFFIC] === END DEBUG ===" << std::endl;
    // === КОНЕЦ ОТЛАДКИ ===
    MIB_IF_TABLE2* table = nullptr;
    if (GetIfTable2(&table) != NO_ERROR) {
        std::cout << "[TRAFFIC] Failed to get interface table" << std::endl;
        return false;
    }

    ULONGLONG total_out_bytes = 0;
    ULONGLONG total_in_bytes = 0;
    int active_interfaces = 0;

    // Итерация по сетевым адаптерам и сбор статистики
    for (ULONG i = 0; i < table->NumEntries; ++i) {
        MIB_IF_ROW2& row = table->Table[i];
        if (row.InterfaceAndOperStatusFlags.HardwareInterface &&
            row.InterfaceAndOperStatusFlags.ConnectorPresent &&
            row.OperStatus == IfOperStatusUp &&
            row.Type != IF_TYPE_SOFTWARE_LOOPBACK) {

            // Извлечение счётчика исходящих октетов
            total_out_bytes += row.OutOctets;
            total_in_bytes += row.InOctets;
            active_interfaces++;
        }
    }

    auto now = std::chrono::steady_clock::now();
    auto elapsed_ms = std::chrono::duration_cast<std::chrono::milliseconds>(now - last_time).count();

    // Первый вызов: инициализируем и выходим
    if (last_out_bytes == 0) {
        last_out_bytes = total_out_bytes;
        last_in_bytes = total_in_bytes;
        last_time = now;
        FreeMibTable(table);
        std::cout << "[TRAFFIC] Initialized counters." << std::endl;
        return false;
    }

    // Ожидаем минимум 1 секунду (не 2!) — для быстрого срабатывания при атаке
    if (elapsed_ms < 1000) {
        FreeMibTable(table);
        return false;
    }

    // Проверка переполнения
    if (total_out_bytes < last_out_bytes || total_in_bytes < last_in_bytes) {
        last_out_bytes = total_out_bytes;
        last_in_bytes = total_in_bytes;
        last_time = now;
        FreeMibTable(table);
        std::cout << "[TRAFFIC] Counter wrap detected — reset." << std::endl;
        return false;
    }

    // Расчет скорости трафика
    ULONGLONG diff_out = total_out_bytes - last_out_bytes;
    ULONGLONG diff_in = total_in_bytes - last_in_bytes;
    double elapsed_sec = elapsed_ms / 1000.0;

    double mb_out_per_sec = (diff_out / (1024.0 * 1024.0)) / elapsed_sec;
    double mb_in_per_sec = (diff_in / (1024.0 * 1024.0)) / elapsed_sec;

    // Точный вывод с 9 знаками после запятой, как в оригинальной версии
    std::cout << std::fixed << std::setprecision(9)
        << "[TRAFFIC] In: " << mb_in_per_sec << " MB/s, "
        << "Out: " << mb_out_per_sec << " MB/s, "
        << "Threshold: " << TRAFFIC_THRESHOLD_MB << " MB/s, "
        << "Active interfaces: " << active_interfaces << std::endl;

    FreeMibTable(table);

    // Обновляем счётчики
    last_out_bytes = total_out_bytes;
    last_in_bytes = total_in_bytes;
    last_time = now;

    // Срабатывание только по **исходящему** трафику (для DDoS-атаки с этого ПК)
    if (mb_out_per_sec > TRAFFIC_THRESHOLD_MB) {
        std::cout << "[NETWORK] HIGH OUTGOING TRAFFIC: " << mb_out_per_sec
            << " MB/s" << std::endl;
        return true; 
    }

    return false;
}

// Функция для опроса сервера на наличие команд
bool check_for_commands_winhttp(const std::string& hostname) {
    std::cout << "=== WINHTTP CHECK_COMMANDS START ===" << std::endl;
    HINTERNET hSession = NULL;
    HINTERNET hConnect = NULL;
    HINTERNET hRequest = NULL;
    bool success = false;
    try {
        std::cout << "[WINHTTP] Initializing..." << std::endl;
        // Инициализация WinHTTP
        hSession = WinHttpOpen(L"EDR Agent/1.0",
            WINHTTP_ACCESS_TYPE_DEFAULT_PROXY,
            WINHTTP_NO_PROXY_NAME,
            WINHTTP_NO_PROXY_BYPASS, 0);
        if (!hSession) {
            std::cout << "WinHttpOpen failed" << std::endl;
            return false;
        }
        std::cout << "[WINHTTP] Connecting to server..." << std::endl;
        // Подключение к серверу
        std::string server_ip = extract_ip_from_url(g_server_url);
        std::wstring wserver_ip(server_ip.begin(), server_ip.end());
        hConnect = WinHttpConnect(hSession, wserver_ip.c_str(), 8000, 0);
        if (!hConnect) {
            std::cout << " WinHttpConnect failed" << std::endl;
            throw std::runtime_error("Connect failed");
        }
        // Создание запроса HTTPS
        std::wstring wpath = L"/api/commands/" + std::wstring(hostname.begin(), hostname.end()) + L"/";
        hRequest = WinHttpOpenRequest(hConnect, L"GET", wpath.c_str(),
            NULL, WINHTTP_NO_REFERER,
            WINHTTP_DEFAULT_ACCEPT_TYPES,
            WINHTTP_FLAG_SECURE); // HTTPS флаг

        if (!hRequest) {
            std::cout << " WinHttpOpenRequest failed" << std::endl;
            throw std::runtime_error("OpenRequest failed");
        }

        // Отключаем проверку сертификата (для примера)
        DWORD dwOption = SECURITY_FLAG_IGNORE_UNKNOWN_CA |
            SECURITY_FLAG_IGNORE_CERT_CN_INVALID |
            SECURITY_FLAG_IGNORE_CERT_DATE_INVALID;
        WinHttpSetOption(hRequest, WINHTTP_OPTION_SECURITY_FLAGS, &dwOption, sizeof(dwOption));

        // Добавляем заголовок аутентификации
        std::wstring auth_header = L"X-Agent-Token: " + std::wstring(AGENT_AUTH_TOKEN.begin(), AGENT_AUTH_TOKEN.end());
        WinHttpAddRequestHeaders(hRequest, auth_header.c_str(), -1, WINHTTP_ADDREQ_FLAG_ADD);

        // Отправка запроса
        BOOL sendResult = WinHttpSendRequest(hRequest,
            WINHTTP_NO_ADDITIONAL_HEADERS, 0,
            WINHTTP_NO_REQUEST_DATA, 0, 0, 0);
        if (!sendResult) {
            std::cout << " WinHttpSendRequest failed" << std::endl;
            throw std::runtime_error("SendRequest failed");
        }
        // Получение ответа
        BOOL receiveResult = WinHttpReceiveResponse(hRequest, NULL);
        if (!receiveResult) {
            std::cout << " WinHttpReceiveResponse failed" << std::endl;
            throw std::runtime_error("ReceiveResponse failed");
        }
        // Чтение данных
        std::string response;
        DWORD dwSize = 0;
        do {
            // Проверяем доступные данные
            if (!WinHttpQueryDataAvailable(hRequest, &dwSize)) {
                std::cout << " WinHttpQueryDataAvailable failed" << std::endl;
                break;
            }
            if (dwSize == 0) break;
            // Читаем данные
            std::vector<char> buffer(dwSize + 1);
            DWORD dwDownloaded = 0;
            if (WinHttpReadData(hRequest, buffer.data(), dwSize, &dwDownloaded)) {
                response.append(buffer.data(), dwDownloaded);
            }
            else {
                std::cout << " WinHttpReadData failed" << std::endl;
                break;
            }
        } while (dwSize > 0);
        std::cout << "WINHTTP SUCCESS" << std::endl;
        std::cout << "RESPONSE: '" << response << "'" << std::endl;
        std::cout << "RESPONSE LENGTH: " << response.length() << std::endl;

        // Парсим и выполняем команды
        if (!response.empty()) {
            try {
                json response_json = json::parse(response);

                // Обновление настраиваемых порогов 
                if (response_json.contains("ddos_connection_threshold")) {
                    THRESHOLD_CONNECTIONS = response_json["ddos_connection_threshold"].get<int>();
                    std::cout << "[CONFIG] Updated connection threshold to: " << THRESHOLD_CONNECTIONS << std::endl;
                }
                if (response_json.contains("ddos_traffic_threshold_mb")) {
                    TRAFFIC_THRESHOLD_MB = static_cast<float>(response_json["ddos_traffic_threshold_mb"].get<double>());
                    std::cout << "[CONFIG] Updated traffic threshold to: " << TRAFFIC_THRESHOLD_MB << " MB/s" << std::endl;
                }

                // Обработка команд 
                if (response_json.contains("commands") && !response_json["commands"].empty()) {
                    std::cout << " Found " << response_json["commands"].size() << " command(s)" << std::endl;
                    for (auto& cmd : response_json["commands"]) {
                        int command_id = cmd["id"];
                        std::string command_type = cmd["type"];
                        std::cout << " Executing: " << command_type << " (ID: " << command_id << ")" << std::endl;
                        if (execute_command(command_type, command_id)) {
                            std::cout << " Command executed, sending confirmation..." << std::endl;
                        }
                        else {
                            std::cout << " Failed to execute command" << std::endl;
                        }
                    }
                    success = true;
                }
                else {
                    std::cout << "No commands available" << std::endl;
                }
            }
            catch (const std::exception& e) {
                std::cout << "JSON parse error: " << e.what() << std::endl;
            }
        }

    }
    catch (const std::exception& e) {
        std::cout << "EXCEPTION: " << e.what() << std::endl;
    }
    catch (...) {
        std::cout << "UNKNOWN EXCEPTION" << std::endl;
    }
    // Очистка ресурсов
    if (hRequest) WinHttpCloseHandle(hRequest);
    if (hConnect) WinHttpCloseHandle(hConnect);
    if (hSession) WinHttpCloseHandle(hSession);
    std::cout << "=== WINHTTP CHECK_COMMANDS END ===" << std::endl;
    return success;
}


// === ФУНКЦИИ UBA ===

void update_behavior_profile() {
    if (g_current_hour == -1) return; 

    for (const auto& app : g_current_session_apps) {
        g_behavior_profile[g_current_hour][app]++;
    }
    std::cout << "[UBA] Updated profile for hour " << g_current_hour << " with apps: ";
    for (const auto& app : g_current_session_apps) {
        std::cout << app << " ";
    }
    std::cout << std::endl;
}

void load_behavior_profile() {
    std::ifstream file("uba_profile.json"); // Используем JSON для удобства
    if (file.is_open()) {
        try {
            json profile_json;
            file >> profile_json;
            g_behavior_profile.clear(); // Очищаем текущий профиль
            for (auto& [hour_str, apps_map] : profile_json.items()) {
                int hour = std::stoi(hour_str);
                for (auto& [app_name, count] : apps_map.items()) {
                    g_behavior_profile[hour][app_name] = count.get<int>();
                }
            }
            std::cout << "[UBA] Loaded behavior profile." << std::endl;
        }
        catch (const std::exception& e) {
            std::cerr << "[UBA] Error loading profile: " << e.what() << std::endl;
        }
        file.close();
    }
    else {
        std::cout << "[UBA] No previous behavior profile found. Starting fresh." << std::endl;
    }
}

void save_behavior_profile() {
    json profile_json;
    for (const auto& [hour, apps_map] : g_behavior_profile) {
        json apps_json;
        for (const auto& [app_name, count] : apps_map) {
            apps_json[app_name] = count;
        }
        profile_json[std::to_string(hour)] = apps_json;
    }
    std::ofstream file("uba_profile.json");
    if (file.is_open()) {
        file << profile_json.dump(4); // Читаемый формат
        file.close();
        std::cout << "[UBA] Saved behavior profile." << std::endl;
    }
}

bool check_user_behavior_anomaly() {
    if (g_current_hour == -1) return false; // Неизвестный час
    std::string hostname = get_hostname();

    bool historical_data_exists_for_current_hour = g_behavior_profile.count(g_current_hour) > 0;
    if (!historical_data_exists_for_current_hour) {
        std::cout << "[UBA] No historical data for hour " << g_current_hour << ". Skipping anomaly check for this cycle." << std::endl;

        return false;
    }

    bool anomaly_detected = false;
    std::string anomaly_description = "Behavioral anomaly detected: ";
    std::vector<std::string> anomalous_apps;

    for (const auto& app : g_current_session_apps) {
        int historical_count = g_behavior_profile[g_current_hour][app];
        if (historical_count < g_anomaly_threshold_count) { 
            anomalous_apps.push_back(app);
            std::cout << "[UBA] Anomaly: App '" << app << "' rarely used in hour " << g_current_hour
                << " (historical count: " << historical_count << ")" << std::endl;
        }
    }

    if (!anomalous_apps.empty()) {
        anomaly_detected = true;
        for (size_t i = 0; i < anomalous_apps.size(); ++i) {
            anomaly_description += anomalous_apps[i];
            if (i < anomalous_apps.size() - 1) anomaly_description += ", ";
        }
        anomaly_description += " were rarely used at this time.";
    }

    if (anomaly_detected) {
        std::cout << "[THREAT]  ALERT: " << anomaly_description << std::endl;
        // Отправляем угрозу на сервер
        json uba_payload;
        uba_payload["hostname"] = hostname;
        uba_payload["threat"] = "user_behavior_anomaly";
        uba_payload["description"] = anomaly_description;
        send_data_to_server(uba_payload.dump());
        std::cout << ">>> Sent UBA threat payload: " << uba_payload.dump() << std::endl;
    }

    return anomaly_detected;
    /*
    // --- ИМИТАЦИЯ АНОМАЛЬНОГО ПОВЕДЕНИЯ --- // для проверки
    // Просто возвращаем true, чтобы имитировать обнаружение аномалии
    std::cout << "[UBA_TEST] Simulating user behavior anomaly detection." << std::endl;
    return true;
    */
}


// === ГЛАВНАЯ ФУНКЦИЯ ===
int main() {
    if (!IsUserAdmin()) {
        std::cerr << "[ERROR] Agent requires administrator privileges. Restarting with elevation..." << std::endl;
        char exe_path[MAX_PATH];
        GetModuleFileNameA(NULL, exe_path, MAX_PATH);
        SHELLEXECUTEINFOA sei = { 0 };
        sei.cbSize = sizeof(SHELLEXECUTEINFOA);
        sei.lpVerb = "runas";
        sei.lpFile = exe_path;
        sei.nShow = SW_NORMAL;
        if (ShellExecuteExA(&sei)) {
            return 0;
        }
        else {
            std::cerr << "[ERROR] Failed to elevate privileges." << std::endl;
            return 1;
        }
    }
   /* if (!IsUserAdmin()) {
        std::cout << "[AGENT] ERROR: This agent must be run as Administrator." << std::endl;
        std::cout << "[AGENT] Please run this program as Administrator." << std::endl;
        system("pause"); // Чтобы увидеть ошибку перед завершением
        return 1; // Программа завершается, если права не получены
    }*/

    WSADATA wsaData;
    if (WSAStartup(MAKEWORD(2, 2), &wsaData) != 0) {
        std::cerr << "WSAStartup failed" << std::endl;
        return 1;
    }

    std::cout << "[AGENT] Starting EDR Agent..." << std::endl;
    create_trap_files();
    initialize_trap_hashes();

    // Инициализация CURL
    curl_global_init(CURL_GLOBAL_DEFAULT);

    // Загрузка и инициализация конфигурации
    std::string server_url = "";
    bool config_initialized = false;
    const int MAX_CONFIG_ATTEMPTS = 3;

    // Пытаемся загрузить конфигурацию из реестра
    server_url = load_config_from_registry();

    if (!server_url.empty()) {
        std::cout << "[CONFIG] Using configuration from registry: " << server_url << std::endl;
        config_initialized = true;
        g_server_url = server_url;
    }
    else {
        // Конфигурация не найдена или невалидна - запрашиваем у пользователя
        std::cout << "[CONFIG] No valid configuration found in registry. Starting setup..." << std::endl;

        for (int attempt = 1; attempt <= MAX_CONFIG_ATTEMPTS; attempt++) {
            std::cout << "\n[CONFIG] Configuration attempt " << attempt << "/" << MAX_CONFIG_ATTEMPTS << std::endl;

            std::string ip = prompt_until_valid_ip();
            std::string test_url = "https://" + ip + ":8000";

            std::cout << "[CONFIG] Testing connection to: " << test_url << std::endl;

            if (test_server_connection(test_url)) {
                // Соединение успешно - сохраняем в реестр
                server_url = test_url;
                g_server_url = server_url;

                std::cout << "[CONFIG] ✅ Connection successful!" << std::endl;

                // Сохраняем в реестр
                if (write_server_url_to_registry(server_url)) {
                    std::cout << "[CONFIG] Configuration saved to registry." << std::endl;
                }
                else {
                    std::cout << "[CONFIG] Failed to save to registry, but URL is valid. Continuing..." << std::endl;
                }

                config_initialized = true;
                break;
            }
            else {
                std::cout << "[CONFIG] Connection failed." << std::endl;

                if (attempt < MAX_CONFIG_ATTEMPTS) {
                    std::cout << "[CONFIG] Please check the IP address and try again." << std::endl;
                }
                else {
                    std::cout << "[CONFIG] Maximum configuration attempts reached. Exiting." << std::endl;
                    curl_global_cleanup();
                    WSACleanup();
                    return 1;
                }
            }
        }
    }

    if (!config_initialized || server_url.empty()) {
        std::cout << "[CONFIG] Failed to initialize configuration. Exiting." << std::endl;
        curl_global_cleanup();
        WSACleanup();
        return 1;
    }

    std::cout << "[CONFIG] Final server URL: " << g_server_url << std::endl;

    
    std::string hostname = get_hostname();
    std::cout << "[DEBUG] My hostname: " << hostname << std::endl;

    bool registered = false;
    int registration_attempts = 0; // Попытки регистрации
    const int MAX_REGISTRATION_ATTEMPTS = 3; // Максимальное кол-во попыток регистрации

    // ЦИКЛ РЕГИСТРАЦИИ 
    while (!registered && registration_attempts < MAX_REGISTRATION_ATTEMPTS) {
        std::cout << "[AGENT] Registration attempt " << (registration_attempts + 1) << "/" << MAX_REGISTRATION_ATTEMPTS << std::endl;

        if (register_agent_on_server(hostname)) {
            std::cout << "[AGENT] Registration successful." << std::endl;
            registered = true;
        }
        else {
            registration_attempts++;
            if (registration_attempts < MAX_REGISTRATION_ATTEMPTS) {
                std::cout << "[AGENT] Registration failed. Retrying in 5 seconds..." << std::endl;
                Sleep(5000);
            }
            else {
                std::cout << "[AGENT] Maximum registration attempts reached." << std::endl;
                std::cout << "[AGENT] Continuing in limited functionality mode." << std::endl;
            }
        }
    }

    std::cout << "[AGENT] Checking hosts file for suspicious content at startup..." << std::endl;
    bool hosts_threat_at_startup = check_hosts_file(); // Этот вызов загрузит начальное состояние и проверит его
    if (hosts_threat_at_startup) {
        // Отправляем угрозу на сервер сразу при запуске, если содержимое подозрительно
        json initial_hosts_payload;
        initial_hosts_payload["hostname"] = hostname;
        initial_hosts_payload["threat"] = "hosts_modified";
        initial_hosts_payload["description"] = "Suspicious modification detected in hosts file at startup.";
        // Добавляем пустые activity_data, так как это событие не связано с процессами
        initial_hosts_payload["activity_data"] = json::array();
        send_data_to_server(initial_hosts_payload.dump());
        std::cout << ">>> Sent initial hosts threat payload: " << initial_hosts_payload.dump() << std::endl;
    }

    // Агент продолжает работу даже если регистрация не удалась
    std::cout << "[AGENT] Starting monitoring cycle..." << std::endl;

    // Запуск потока обновления OTX
    std::thread otx_update_thread(update_otx_loop);
    otx_update_thread.detach(); // Поток работает независимо

    // Загрузка IoC 
    if (!load_threat_intelligence_from_otx()) {
        std::cout << "[AGENT] WARNING: Could not load malicious IPs from OTX on startup. Continuing with empty list." << std::endl;
    }

    // Загрузка профиля поведения
    load_behavior_profile();

    const int NORMAL_DELAY_MS = 10000;
    const int ISOLATED_RETRY_DELAY_MS = 30000;

    while (true) {
        std::cout << "[AGENT] Cycle start..." << std::endl;

        //debug_current_connections(); // ДЛЯ ОТЛАДКИ

        // Обновление текущего часа
        auto now = std::chrono::system_clock::now();
        std::time_t now_c = std::chrono::system_clock::to_time_t(now);
        struct std::tm timeinfo; // Создаём локальную переменную для хранения времени

        if (localtime_s(&timeinfo, &now_c) == 0) { // localtime_s возвращает 0 при успехе
            int current_hour_check = timeinfo.tm_hour; // Используем поле структуры

            if (current_hour_check != g_current_hour) {
                // Час изменился
                if (g_current_hour != -1) { // Если это не первый цикл
                    // Сохраняем данные предыдущего часа в профиль
                    update_behavior_profile();
                    save_behavior_profile();
                }
                g_current_hour = current_hour_check;
                g_current_session_apps.clear(); // Начинаем сбор для нового часа
                std::cout << "[UBA] New hour detected: " << g_current_hour << std::endl;
            }
        }
        else {
            std::cerr << "[UBA] Error: localtime_s failed, cannot determine current hour." << std::endl;
        }

        // СБОР ДАННЫХ ОБ АКТИВНОСТИ И УГРОЗАХ 
        json activity_data = get_process_activity();

        // Извлекаем имена процессов из activity_data и добавляем в g_current_session_apps
        if (activity_data.contains("activity_data") && activity_data["activity_data"].is_array()) {
            for (const auto& entry : activity_data["activity_data"]) {
                if (entry.contains("name") && entry["name"].is_string()) {
                    std::string app_name = entry["name"];
                    // Приводим к нижнему регистру для согласованности
                    std::transform(app_name.begin(), app_name.end(), app_name.begin(), ::tolower);
                    g_current_session_apps.insert(app_name);
                }
            }
        }

        json payload;
        payload["hostname"] = hostname;
        payload["activity_data"] = activity_data["activity_data"];

        bool uba_threat = check_user_behavior_anomaly();

        if (detect_malicious_ip_connection()) {
            payload["threat"] = "malicious_ip_connection";
            payload["description"] = "Connection detected to a known malicious IP address from OTX.";
        }
        else if (detect_malicious_processes_by_name_from_otx()) {
            payload["threat"] = "malicious_process";
            payload["description"] = "Malicious process detected from OTX threat intelligence.";
        }
        else if (check_hosts_file()) {
            payload["threat"] = "hosts_modified";
            payload["description"] = "Suspicious modification detected in hosts file.";
        }
        else if (check_startup_registry()) {
            payload["threat"] = "startup_modified";
            payload["description"] = "Suspicious startup entry detected.";
        }
        else if (detect_ddos_attack()) {
            payload["threat"] = "ddos_detected";
            payload["description"] = "Excessive number of outgoing TCP connections detected.";
        }
        else if (detect_high_outgoing_traffic()) {
            payload["threat"] = "high_outgoing_traffic";
            payload["description"] = "Anomalously high outgoing network traffic detected.";
        }
        else if (check_for_ransomware()) {
            payload["threat"] = "ransomware_detected";
            payload["description"] = "Attempt to modify decoy files detected.";
        }
        else if (check_processes_from_temp()) {
            payload["threat"] = "process_from_temp";
            payload["description"] = "Process executed from TEMP directory.";
        }
        else if (check_suspicious_temp_files()) { 
            std::cout << "[TEMP] Scanning for suspicious EXE files..." << std::endl;
            payload["threat"] = "suspicious_temp_exe";
            payload["description"] = "Suspicious executable file detected in TEMP directory.";
        }
        else if (uba_threat) {
            payload["threat"] = "user_behavior_anomaly";
            payload["description"] = "Behavioral anomaly detected based on process launch patterns.";
        }

        // Изоляция 
        if (g_is_isolated_state) {
            std::cout << "[AGENT] Agent is in ISOLATED STATE." << std::endl;
            std::cout << "[AGENT] Checking for UNISOLATE command only..." << std::endl;
            bool commands_success = check_for_commands_winhttp(hostname);

            if (!g_is_isolated_state) {
                // Успешно вышли из изоляции — продолжаем нормальный цикл
                std::cout << "[AGENT] Isolation state cleared. Resuming normal operation." << std::endl;
            }
            else if (!commands_success) {
                std::cout << "[AGENT] Still unable to communicate. Retrying in 30 seconds..." << std::endl;
                Sleep(ISOLATED_RETRY_DELAY_MS);
                continue; // Пропускаем отправку данных и повторную проверку команд
            }
            // Если связь есть, но UNISOLATE ещё не пришёл — просто продолжаем
        }

        // ОТПРАВКА ДАННЫХ (только если не в изоляции ИЛИ только что вышли) 
        if (!g_is_isolated_state) {
            std::cout << "[AGENT] Normal operation mode." << std::endl;
            //std::cout << ">>> Sending payload: " << payload.dump() << std::endl;
            send_data_to_server(payload.dump());
        }

        // В изоляции: проверяем только UNISOLATE
        // В нормальном режиме: получаем любые команды
        if (!g_is_isolated_state) {
            std::cout << "[AGENT] Checking for commands from server..." << std::endl;
        }
        check_for_commands_winhttp(hostname);

        // Задержка 
        int delay = g_is_isolated_state ? ISOLATED_RETRY_DELAY_MS : NORMAL_DELAY_MS;
        std::cout << "[AGENT] Waiting " << (delay / 1000) << " seconds..." << std::endl;
        Sleep(delay);
    }
    return 0;
}