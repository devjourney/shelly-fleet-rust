//! Constants shared by all Shelly fleet utilities.

pub const DEFAULT_SUBNET: &str = "192.168.1.0/24";
pub const SHELLY_AUTH_USER: &str = "admin";
pub const SHELLY_PWD_ENV_VAR: &str = "SHELLY_PWD";
pub const SHELLY_SANITIZE_CSV_ENV_VAR: &str = "SHELLY_SANITIZE_CSV";

pub const MAX_DURATION_SECS: f64 = 86_400.0;
pub const DEFAULT_MAX_SCAN_HOSTS: u64 = 65_536;
pub const MAX_DISCOVERY_RESPONSE_BYTES: usize = 64 * 1024;
pub const MAX_RPC_RESPONSE_BYTES: usize = 2 * 1024 * 1024;
pub const MAX_ERROR_RESPONSE_BYTES: usize = 16 * 1024;
pub const MAX_BACKUP_ARCHIVE_BYTES: u64 = 32 * 1024 * 1024;
pub const MAX_BACKUP_UNCOMPRESSED_TOTAL_BYTES: u64 = 64 * 1024 * 1024;
pub const MAX_BACKUP_ENTRY_UNCOMPRESSED_BYTES: u64 = 16 * 1024 * 1024;
pub const MAX_BACKUP_MANIFEST_BYTES: u64 = 1024 * 1024;
pub const MAX_BACKUP_KEY_FILE_BYTES: u64 = 64 * 1024;
pub const MAX_BACKUP_ZIP_ENTRIES: usize = 256;
pub const MAX_BACKUP_CHUNK_SIZE: usize = 1024 * 1024;
pub const MAX_BACKUP_FILENAME_COMPONENT_CHARS: usize = 64;

pub const DEFAULT_RPC_TIMEOUT: f64 = 4.0;
pub const DEFAULT_BACKUP_RPC_TIMEOUT: f64 = 15.0;
pub const DEFAULT_BACKUP_REBOOT_DELAY_MS: u64 = 1000;
pub const DEFAULT_BACKUP_INITIAL_WAIT: f64 = 8.0;
pub const DEFAULT_BACKUP_POLL_INTERVAL: f64 = 3.0;
pub const DEFAULT_BACKUP_WAIT_TIMEOUT: f64 = 180.0;
pub const DEFAULT_BACKUP_CHUNK_SIZE: usize = 1024;
pub const DEFAULT_SCAN_TIMEOUT: f64 = 1.5;
pub const DEFAULT_SCAN_CONNECT_TIMEOUT: f64 = 0.75;
pub const DEFAULT_MDNS_BROWSE_TIME: f64 = 5.0;
pub const DEFAULT_MDNS_RESOLVE_TIMEOUT: f64 = 3.0;
pub const SHELLY_MDNS_SERVICE_TYPE: &str = "_shelly._tcp.local.";

pub const DEFAULT_RPC_CONCURRENCY: usize = 32;
pub const DEFAULT_SCAN_CONCURRENCY: usize = 64;

pub const SHELLY_DISCOVERY_PATH: &str = "/shelly";
pub const RPC_SHELLY_LIST_METHODS_PATH: &str = "/rpc/Shelly.ListMethods";
pub const RPC_SHELLY_LIST_TIMEZONES_PATH: &str = "/rpc/Shelly.ListTimezones";
pub const RPC_GET_STATUS_PATH: &str = "/rpc/Shelly.GetStatus";
pub const RPC_CHECK_UPDATE_STABLE_PATH: &str = "/rpc/Shelly.CheckForUpdate?stage=stable";
pub const RPC_UPDATE_STABLE_PATH: &str = "/rpc/Shelly.Update?stage=stable";
pub const RPC_WIFI_GET_CONFIG_PATH: &str = "/rpc/WiFi.GetConfig";
pub const RPC_CLOUD_GET_CONFIG_PATH: &str = "/rpc/Cloud.GetConfig";
pub const RPC_CLOUD_SET_CONFIG_PATH: &str = "/rpc/Cloud.SetConfig";
pub const RPC_CLOUD_GET_STATUS_PATH: &str = "/rpc/Cloud.GetStatus";
pub const RPC_MATTER_GET_CONFIG_PATH: &str = "/rpc/Matter.GetConfig";
pub const RPC_MATTER_SET_CONFIG_PATH: &str = "/rpc/Matter.SetConfig";
pub const RPC_MATTER_GET_STATUS_PATH: &str = "/rpc/Matter.GetStatus";
pub const RPC_MODBUS_GET_CONFIG_PATH: &str = "/rpc/Modbus.GetConfig";
pub const RPC_MODBUS_SET_CONFIG_PATH: &str = "/rpc/Modbus.SetConfig";
pub const RPC_MODBUS_GET_STATUS_PATH: &str = "/rpc/Modbus.GetStatus";
pub const RPC_BLE_GET_CONFIG_PATH: &str = "/rpc/BLE.GetConfig";
pub const RPC_BLE_GET_STATUS_PATH: &str = "/rpc/BLE.GetStatus";
pub const RPC_MQTT_GET_CONFIG_PATH: &str = "/rpc/MQTT.GetConfig";
pub const RPC_MQTT_GET_STATUS_PATH: &str = "/rpc/MQTT.GetStatus";
pub const RPC_SCRIPT_LIST_PATH: &str = "/rpc/Script.List";
pub const RPC_SCRIPT_GET_STATUS_PATH: &str = "/rpc/Script.GetStatus";
pub const RPC_KVS_GET_PATH: &str = "/rpc/KVS.Get";
pub const RPC_SYS_GET_CONFIG_PATH: &str = "/rpc/Sys.GetConfig";
pub const RPC_SYS_SET_CONFIG_PATH: &str = "/rpc/Sys.SetConfig";
pub const RPC_SYS_GET_STATUS_PATH: &str = "/rpc/Sys.GetStatus";
pub const RPC_SYS_CREATE_BACKUP_PATH: &str = "/rpc/Sys.CreateBackup";
pub const RPC_SYS_DOWNLOAD_BACKUP_PATH: &str = "/rpc/Sys.DownloadBackup";
pub const RPC_SYS_UPLOAD_BACKUP_PATH: &str = "/rpc/Sys.UploadBackup";
pub const RPC_SYS_RESTORE_BACKUP_PATH: &str = "/rpc/Sys.RestoreBackup";
pub const RPC_SHELLY_REBOOT_PATH: &str = "/rpc/Shelly.Reboot";
pub const RPC_SHELLY_SET_AUTH_PATH: &str = "/rpc/Shelly.SetAuth";

pub const DEVICE_HEADERS: [&str; 8] = [
    "ip",
    "generation",
    "model_or_type",
    "app",
    "id_or_mac",
    "version",
    "auth_enabled",
    "name",
];

pub const UPDATE_OUTPUT_HEADERS: [&str; 5] = [
    "ip",
    "name",
    "current_firmware_version",
    "available_firmware_version",
    "auth_required",
];
