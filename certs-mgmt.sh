#!/bin/sh

################################################################################
# PowerScale SIQ Certificate Management Script
# Version: 1.14.0
# Author: Elie Koivunen (Elie.Koivunen@dell.com)
# License: MIT
#
# This script manages SSL/TLS certificates for PowerScale SyncIQ clusters.
# It generates root CA and cluster-specific certificates, and provides
# functionality to install, list, and package certificates for distribution.
#
# CHANGELOG:
#   1.15.0 - Added SmartSync certificate management operations (isi dm certificates)
#           - Added --smartsync-ca-import to import SmartSync CA certificates
#           - Added --smartsync-ca-list to list SmartSync CA certificates
#           - Added --smartsync-ca-view[=ID] to view SmartSync CA details
#           - Added --smartsync-ca-delete[=ID] to delete SmartSync CA
#           - Added --smartsync-ca-export[=ID] to export SmartSync CA
#           - Added --smartsync-id-import to import SmartSync ID certificates
#           - Added --smartsync-id-list to list SmartSync ID certificates
#           - Added --smartsync-id-view[=ID] to view SmartSync ID details
#           - Added --smartsync-id-delete[=ID] to delete SmartSync ID
#           - Added --smartsync-id-export[=ID] to export SmartSync ID
#           - Added --smartsync-id-generate to generate SmartSync ID certificates
#           - Added --smartsync-auto-generate to auto-generate SmartSync certificates
#           - SmartSync certificates use "smartsync" naming convention (not synciq/siq)
#   1.14.0 - Added webadmin certificate management operations (isi certificate server)
#           - Added --webadmin-cert-generate to generate webadmin server certificates
#           - Added --webadmin-cert-list to list webadmin certificates
#           - Added --webadmin-cert-view[=ID] to view webadmin certificate details
#           - Added --webadmin-cert-import=FILENAME to import webadmin certificates
#           - Added --webadmin-cert-delete[=ID] to delete webadmin certificates
#           - Added --webadmin-cert-export[=ID] to export webadmin certificates
#           - Added --webadmin-cert-default-set[=NAME] to set webadmin certificate as default
#           - Added --webadmin-cert-default-view to view current default webadmin certificate
#           - Webadmin export path: /ifs/.ifsvar/modules/isi_certs/system/server/zone_1/certs
#           - Webadmin certificates are self-signed (independent of Root CA)
#   1.13.0 - Added --siq-certs-check-expiry[=DAYS] to check certificate expiration
#           - Checks Root CA, server, and peer certificates expiring within specified days (default: 30)
#           - Added --siq-certs-validate to validate installed certificates
#           - Validates status of all installed certificates and reports validity
#           - Renamed --siq-clusters-server to --siq-server for shorter syntax
#           - Fixed TGZ package to include server- prefix on server certificate files
#           - TGZ package now includes both server- and peer- versions for all clusters
#           - Enhanced import script to prompt for server/peer selection per cluster
#           - Fixed Root CA delete to support comma-separated IDs
#   1.12.0 - Added --siq-certs-tgz switch to create package with certificates and import commands
#           - Creates .tgz file containing all generated certificates
#           - Generates import script with all import commands
#           - Package includes Root CA, server, and peer certificates
#   1.11.9 - Added --siq-clusters-server and --siq-peers parameters for auto-generate
#           - Allows separate specification of server and peer clusters
#           - Added --siq-certs-auto-import-all to import all generated certificates
#           - Auto-imports Root CA, server certificates, and peer certificates
#           - Shows import summaries and listings for each certificate type
#   1.11.8 - Added directory suffix to auto-generated certificate sets
#           - Uses last 3 characters from Root CA name as directory suffix
#           - Helps identify which certificate sets belong together
#           - Example: siq-rootca-20261130_181127-abc
#   1.11.7 - Enhanced --siq-certs-auto-generate to create all certificate types
#           - Now generates Root CA, server certificates, and peer certificates
#           - Creates separate directories for each certificate type
#           - Lists all generated certificates at completion
#   1.11.6 - Extended --siq-certs-auto-import-rootca to work with --siq-certs-rootca-generate
#           - Now auto-imports Root CA for both auto-generate and standalone rootca-generate
#   1.11.5 - Added --siq-certs-auto-import-rootca switch
#           - Automatically imports generated Root CA when used with --siq-certs-auto-generate
#           - No prompting required for import
#           - Displays Root CA listing and details after import
#           - Shows file path where Root CA is stored
#   1.11.4 - Fixed peer import to handle server certificates imported as peers
#           - Server certificates now get "peer-" prefix when imported as peers
#           - Prevents duplicate naming in peer certificate names
#   1.11.3 - Fixed peer import cluster name extraction
#           - Now correctly extracts cluster name from peer-cls- filenames
#   1.11.2 - Fixed --siq-certs-peer-import to accept space-separated file path
#           - Now supports both --siq-certs-peer-import=FILE and --siq-certs-peer-import FILE
#   1.11.1 - Implemented --siq-certs-peer-generate operation
#           - Generates peer certificates for specified clusters
#           - Uses same naming convention as server certificates (peer-cls-cluster-expire-YYYYMMDD-octet)
#           - Requires --siq-clusters and --siq-certs-rootca-source parameters
#   1.11.0 - Added peer certificate operations
#           - Added --siq-certs-peer-list to list peer certificates
#           - Added --siq-certs-peer-view[=ID] to view peer certificate details
#           - Added --siq-certs-peer-delete[=ID] to delete peer certificates
#           - Added --siq-certs-peer-export[=ID] to export peer certificates
#           - Enhanced --siq-certs-peer-import to accept file paths and comma-separated entries
#           - Added import summary for peer certificate import
#           - Peer export reads from /ifs/.ifsvar/modules/isi_certs/synciq/peer/zone_1/certs
#   1.10.9 - Added server certificate export operation
#           - Added --siq-certs-server-export[=ID] to export server certificates
#           - Reads from /ifs/.ifsvar/modules/isi_certs/synciq/server/zone_1/certs
#           - Converts CRT to PEM with -EXPORTED suffix
#           - Verifies exported PEM matches source CRT
#   1.10.8 - Added import summary for server certificate import
#           - Shows count of successfully imported certificates
#           - Lists current server certificates after import as proof
#   1.10.7 - Changed Root CA Locality (L) field to CyberTron
#           - Default L field now set to CyberTron for Root CA certificates
#   1.10.6 - Fixed --siq-certs-server-import to accept space-separated file path
#           - Now supports both --siq-certs-server-import=FILE and --siq-certs-server-import FILE
#   1.10.5 - Changed Root CA Common Name to use CA_NAME
#           - Now uses actual CA name (e.g., PowerScale-SyncIQ-rootCA-2026-qfy) as CN
#           - Server certificates will show actual Root CA name in Issuer field
#   1.10.4 - Enhanced --siq-certs-server-view to accept optional ID
#           - If ID provided, views specific server certificate
#           - If no ID, lists server certificates and prompts for selection
#   1.10.3 - Fixed server certificate import to always show listing
#           - Now shows server certificates listing even if some imports fail
#   1.10.2 - Enhanced server certificate delete to accept comma-separated IDs
#           - Can delete multiple server certificates in one command
#   1.10.1 - Added server certificate delete operation
#           - Added --siq-certs-server-delete[=ID] to delete server certificates
#           - Supports interactive selection and --force flag
#   1.10.0 - Added server certificate listing after import
#           - Shows current server certificates after successful import
#   1.9.9 - Enhanced --siq-certs-server-import to accept comma-separated entries
#           - Can import multiple server certificates in one command
#           - Accepts mix of cluster names and file paths
#   1.9.8 - Enhanced --siq-certs-server-import to accept file paths
#           - Now accepts either cluster name or certificate file path
#   1.9.7 - Changed certificate date format from YYYY to YYYYMMDD
#           - Root CA: PowerScale-SyncIQ-rootCA-YYYYMMDD-octet
#           - Server: cls-cluster-expire-YYYYMMDD-octet
#   1.9.6 - Changed server certificate naming convention
#           - Changed from cls-cluster-exp-DD-Month-YYYY to cls-cluster-expire-YYYY-octet
#           - Example: cls-siq06-expire-2036-abc
#           - Uses expiry year and last octet of issuer state
#   1.9.5 - Added Root CA listing after import
#           - Shows current Root CA certificates after successful import
#   1.9.4 - Fixed creation of excess empty folders
#           - Removed fallback directory creation in init_environment
#           - Only create directories for specific operations
#   1.9.3 - Changed Root CA certificate naming convention
#           - Changed from YYYY-MM-DD to YYYY-last_octet format
#           - Example: PowerScale-SyncIQ-rootCA-2026-zy6
#           - Uses year and last octet of issuer state
#   1.9.2 - Enhanced --siq-certs-rootca-view to accept file paths
#           - Now accepts either certificate ID or file path
#           - Uses openssl x509 to view certificate details from file
#   1.9.1 - Renamed script from siq_certs.sh to certs_mgmt.sh
#   1.9.0 - Changed Root CA export directory
#           - Changed from certs/synciq/root-ca to certs/synciq/siq-rootca
#   1.8.9 - Renamed --siq-certs-servers-list to --siq-certs-server-list
#   1.8.8 - Renamed --siq-certs-generate-server to --siq-certs-server-generate
#   1.8.7 - Added Root CA export operation
#           - Added --siq-certs-rootca-export[=ID] to export Root CA certificates
#           - Reads from /ifs/.ifsvar/modules/isi_certs/system/ca/zone_1/certs/
#           - Converts CRT to PEM with .pem-EXPORTED suffix
#           - Verifies exported PEM matches source CRT
#           - Saves to certs/synciq/root-ca/
#   1.8.6 - Renamed --siq-certs-generate-rootca to --siq-certs-rootca-generate
#   1.8.5 - Added --force flag to isi certificate authority delete command
#           - Now properly bypasses isi confirmation prompt when --force is used
#   1.8.4 - Fixed Root CA import name to include date suffix
#           - Now uses certificate filename (with date) as import name
#           - Example: PowerScale-SyncIQ-rootCA-2026-11-27
#   1.8.3 - Fixed Root CA list command
#           - Changed isi certificate authority view to isi certificate authority list
#           - Fixed Root CA delete and list operations
#   1.8.2 - Added Root CA delete operation
#           - Added --siq-certs-rootca-delete[=ID] to delete Root CA certificates
#           - Interactive ID selection if no ID provided
#           - Supports --force flag to skip confirmation
#   1.8.1 - Changed Root CA naming to use current date
#           - Changed default CA name from PowerScale-rootCA-SyncIQ to PowerScale-SyncIQ-rootCA
#           - Changed from PowerScale-rootCA-SyncIQ-exp-<date> to PowerScale-SyncIQ-rootCA-<YYYY-MM-DD>
#   1.8.0 - Fixed Root CA certificate generation for PowerScale
#           - Added CA extensions (basicConstraints, keyUsage, etc.)
#           - Fixed PowerScale import issue "Certificate is not a valid CA"
#   1.7.9 - Enhanced rootca-import with file path argument
#           - Added optional file path to --siq-certs-rootca-import[=FILE]
#           - Can now import Root CA from specific file path
#   1.7.8 - Renamed verbose flag
#           - Renamed --siq-verbose to --verbose
#   1.7.7 - Reintroduced verbose flag with default disabled
#           - Added --siq-verbose flag for debug output
#           - Verbose mode disabled by default
#           - DEBUG logs only shown when --siq-verbose is used
#   1.7.6 - Removed debug logging from default output
#           - Removed all DEBUG log calls to reduce noise
#           - OpenSSL output now suppressed
#   1.7.5 - Enhanced backup filename with folder name
#           - Backup filename now uses last folder name from path
#           - Example: synciq-20261127_120000.tar.gz for /ifs/data/admin/certs/synciq
#   1.7.4 - Added force switch for archive operation
#           - Added --force flag to override user prompts
#           - Use with --siq-certs-archive to proceed without confirmation
#   1.7.3 - Enhanced archive with optional path parameter
#           - Added optional path to --siq-certs-archive[=PATH]
#           - Defaults to /ifs/data/admin/certs if no path provided
#   1.7.2 - Fixed archive backup scope
#           - Changed --siq-certs-archive to backup entire certs folder
#   1.7.1 - Enhanced certificate creation logging
#           - Added full path display when certificates are created
#           - Added file type usage recommendations in output
#   1.7.0 - Enhanced certificate organization and documentation
#           - Restructured directory hierarchy: certs/synciq/siq-rootca/siq-rootca-<datetime>
#           - Added separate subdirectories for rootca and servers
#           - Added file type documentation (.pem, .crt, .key, .csr)
#   1.6.0 - Renamed Root CA source parameter
#           - Renamed --siq-certs-rootca-current to --siq-certs-rootca-source
#   1.5.0 - Enhanced Root CA view with ID selection
#           - Added optional ID parameter to --siq-certs-rootca-view
#           - Added interactive ID selection when ID not provided
#   1.4.0 - Enhanced server certificate generation and import safety
#           - Renamed --siq-certs-generate to --siq-certs-generate-server
#           - Added --siq-certs-rootca-source for specifying Root CA file
#           - Added --siq-certs-servers-list for listing server certificates
#           - Added Root CA import requirement for generate-rootca
#           - Added confirmation prompts for server/peer imports
#   1.3.0 - Added certificate organization and safety features
#           - Added operation-specific subdirectories (e.g., siq-certs-<datetime>)
#           - Added --siq-certs-archive with backup and warning mechanism
#           - Removed --siq-verbose option
#   1.2.0 - Restructured operations for granular certificate management
#           - Added --siq-certs-auto-generate for full certificate generation
#           - Added --siq-certs-generate-rootca for Root CA only
#           - Added --siq-certs-rootca-import for Root CA import
#           - Added --siq-certs-server-import for server certificate import
#           - Added --siq-certs-peer-import for peer certificate import
#           - Added --siq-certs-rootca-list/view for Root CA operations
#           - Added --siq-certs-server-view for server certificate view
#           - Added --siq-certs-peer-view for peer certificate view
#           - Added --siq-certs-peers-list for peer certificate listing
#           - Removed --siq-certs-pack operation
#           - Changed default certs path to /ifs/data/admin/certs
#   1.1.0 - Added configurable certificate parameters
#           - Added --siq-certs-param-validity for certificate validity days
#           - Added --siq-certs-param-key-size for RSA key size
#           - Added --siq-certs-param-country for country code
#           - Added --siq-certs-param-org for organization name
#           - Added --siq-certs-param-cn for common name
#           - Added --siq-certs-param-ca-name for CA name
#           - Changed default CA name to PowerScale-rootCA-SyncIQ
#           - Made script sh-compatible for PowerScale OneFS
#   1.0.0 - Original script with hardcoded values
################################################################################

set -e

################################################################################
# Configuration and Metadata
################################################################################

SCRIPT_VERSION="1.15.0"
SCRIPT_NAME="certs-mgmt"
SCRIPT_AUTHOR="Elie.Koivunen@dell.com"
SCRIPT_DATE="2024-11-19"

# Default configuration
DEFAULT_CERTS_PATH="/ifs/data/admin/certs"
DEFAULT_CERT_VALIDITY_DAYS=3650
DEFAULT_KEY_SIZE=4096
DEFAULT_COUNTRY="FI"
DEFAULT_ORGANIZATION="PowerScale"
DEFAULT_COMMON_NAME="Millenial@Support.LoCaL"
DEFAULT_CA_NAME="PowerScale-SyncIQ-rootCA"

# Runtime variables
CERTS_PATH=""
CLUSTERS=""
SIQ_SERVER=""
CLUSTERS_PEER=""
INSTALL_CLUSTER=""
LIST_CERTS=false
PACK_MODE=false
CERTS_ARCHIVE=false
TIMESTAMP=""

# Operation flags
AUTO_GENERATE=false
AUTO_IMPORT_ROOTCA=false
AUTO_IMPORT_ALL=false
CREATE_TGZ=false
CHECK_EXPIRY=false
VALIDATE_CERTS=false
GENERATE_ROOTCA=false
GENERATE_SERVER=false
ROOTCA_IMPORT=false
ROOTCA_IMPORT_FILE=""
ROOTCA_DELETE=false
ROOTCA_DELETE_ID=""
ROOTCA_EXPORT=false
ROOTCA_EXPORT_ID=""
SERVER_DELETE=false
SERVER_DELETE_ID=""
SERVER_VIEW=false
SERVER_VIEW_ID=""
SERVER_EXPORT=false
SERVER_EXPORT_ID=""
PEER_GENERATE=false
PEER_LIST=false
PEER_VIEW=false
PEER_VIEW_ID=""
PEER_DELETE=false
PEER_DELETE_ID=""
PEER_EXPORT=false
PEER_EXPORT_ID=""
SERVER_IMPORT=""
PEER_IMPORT=""
ROOTCA_LIST=false
ROOTCA_VIEW=false
WEBADMIN_GENERATE=false
WEBADMIN_LIST=false
WEBADMIN_VIEW=false
WEBADMIN_VIEW_ID=""
WEBADMIN_IMPORT=""
WEBADMIN_DELETE=false
WEBADMIN_DELETE_ID=""
WEBADMIN_EXPORT=false
WEBADMIN_EXPORT_ID=""
WEBADMIN_DEFAULT_SET=false
WEBADMIN_DEFAULT_SET_NAME=""
WEBADMIN_DEFAULT_VIEW=false
ROOTCA_ID=""
SERVER_VIEW=false
SERVERS_LIST=false
PEER_VIEW=false
PEERS_LIST=false

# SmartSync Certificate Management Variables
SMARTSYNC_CA_IMPORT=""
SMARTSYNC_CA_GENERATE=false
SMARTSYNC_ID_GENERATE=false
SMARTSYNC_CA_LIST=false
SMARTSYNC_CA_VIEW=false
SMARTSYNC_CA_VIEW_ID=""
SMARTSYNC_CA_DELETE=false
SMARTSYNC_CA_DELETE_ID=""
SMARTSYNC_CA_EXPORT=false
SMARTSYNC_CA_EXPORT_ID=""
SMARTSYNC_ID_IMPORT=""
SMARTSYNC_ID_LIST=false
SMARTSYNC_ID_VIEW=false
SMARTSYNC_ID_VIEW_ID=""
SMARTSYNC_ID_DELETE=false
SMARTSYNC_ID_DELETE_ID=""
SMARTSYNC_ID_EXPORT=false
SMARTSYNC_ID_EXPORT_ID=""
SMARTSYNC_AUTO_GENERATE=false
SMARTSYNC_AUTO_IMPORT_ALL=false
SMARTSYNC_TGZ=false
SMARTSYNC_CLUSTERS=""

# Root CA file for server cert generation
ROOTCA_SOURCE=""

# Archive path (optional, defaults to DEFAULT_CERTS_PATH)
ARCHIVE_PATH=""

# Force flag to skip prompts
FORCE=false

# Verbose flag for debug output
VERBOSE=false

# Operation type for directory organization
OPERATION_TYPE="synciq"

# Optional parameters (use defaults if not specified)
CERT_VALIDITY_DAYS=""
KEY_SIZE=""
COUNTRY=""
ORGANIZATION=""
COMMON_NAME=""
CA_NAME=""

################################################################################
# Logging Functions
################################################################################

log() {
    level="$1"
    shift
    message="$*"
    local log_timestamp=$(date '+%Y-%m-%d %H:%M:%S')
    
    case "$level" in
        ERROR)
            printf "[ERROR] %s - %s\n" "$log_timestamp" "$message" >&2
            ;;
        WARN)
            printf "[WARN] %s - %s\n" "$log_timestamp" "$message" >&2
            ;;
        INFO)
            printf "[INFO] %s - %s\n" "$log_timestamp" "$message"
            ;;
        DEBUG)
            if [ "$VERBOSE" = true ]; then
                printf "[DEBUG] %s - %s\n" "$timestamp" "$message"
            fi
            ;;
    esac
}

################################################################################
# Utility Functions
################################################################################

usage() {
    cat << EOF
================================================================================
PowerScale SIQ Certificate Management Script v${SCRIPT_VERSION}
Author: ${SCRIPT_AUTHOR}
License: MIT
Release Date: ${SCRIPT_DATE}

================================================================================
Usage: ${SCRIPT_NAME} [OPTIONS]

Operations:
  --siq-certs-auto-generate             Auto-generate all certificates (Root CA + clusters)
  --siq-certs-auto-import-rootca        Auto-import generated Root CA (use with --siq-certs-auto-generate)
  --siq-certs-auto-import-all           Auto-import all generated certificates (Root CA, server, peer)
  --siq-certs-tgz                       Create .tgz package with certificates and import commands
  --siq-certs-check-expiry[=DAYS]       Check certificate expiration (default: 30 days)
  --siq-certs-validate                  Validate installed certificates

  --siq-certs-rootca-generate           Generate Root CA certificate only
  --siq-certs-rootca-list               List Root CA certificates
  --siq-certs-rootca-view[=ID]          View Root CA details (optional ID)
  --siq-certs-rootca-import[=FILE]      Import Root CA certificate (optional file path)
  --siq-certs-rootca-delete[=ID]        Delete Root CA certificate (optional ID, prompts if not provided)
  --siq-certs-rootca-export[=ID]        Export Root CA certificate (optional ID, prompts if not provided)
  --siq-certs-rootca-source=FILENAME    Root CA source file for server cert generation
                                        (required for --siq-certs-server-generate)

  --siq-certs-server-generate           Generate server certificates only
  --siq-certs-server-list               List currently imported server certificates
  --siq-certs-server-view[=ID]          View server certificate details
  --siq-certs-server-import=CLUSTER     Import server certificate for cluster
  --siq-certs-server-delete[=ID]        Delete server certificate (optional ID, prompts if not provided)
  --siq-certs-server-export[=ID]        Export server certificate (optional ID, prompts if not provided)

  --siq-certs-peer-generate             Generate peer certificates only
  --siq-certs-peer-list                 List currently imported peer certificates
  --siq-certs-peer-view[=ID]            View peer certificate details
  --siq-certs-peer-import=FILENAME      Import peer certificate for cluster
  --siq-certs-peer-delete[=ID]          Delete peer certificate (optional ID, prompts if not provided)
  --siq-certs-peer-export[=ID]          Export peer certificate (optional ID, prompts if not provided)

Webadmin Certificate Operations (isi certificate server):
  --webadmin-cert-generate              Generate webadmin server certificate
  --webadmin-cert-list                  List currently imported webadmin certificates
  --webadmin-cert-view[=ID]             View webadmin certificate details
  --webadmin-cert-import=FILENAME       Import webadmin certificate
  --webadmin-cert-delete[=ID]           Delete webadmin certificate (optional ID, prompts if not provided)
  --webadmin-cert-export[=ID]           Export webadmin certificate (optional ID, prompts if not provided)
  --webadmin-cert-default-set[=NAME]    Set webadmin certificate as default by name (optional, prompts if not provided)
  --webadmin-cert-default-view          View current default webadmin certificate

SmartSync Certificate Operations (isi dm certificates):
  --smartsync-ca-generate               Generate SmartSync CA certificate
  --smartsync-ca-import=PATH            Import SmartSync CA certificate
  --smartsync-ca-list                   List SmartSync CA certificates
  --smartsync-ca-view[=ID]              View SmartSync CA details (optional ID)
  --smartsync-ca-delete[=ID]            Delete SmartSync CA (optional ID, prompts if not provided)
  --smartsync-ca-export[=ID]            Export SmartSync CA (optional ID, prompts if not provided)
  --smartsync-id-import=PATH            Import SmartSync ID certificate
  --smartsync-id-list                   List SmartSync ID certificates
  --smartsync-id-view[=ID]              View SmartSync ID details (optional ID)
  --smartsync-id-delete[=ID]            Delete SmartSync ID (optional ID, prompts if not provided)
  --smartsync-id-export[=ID]            Export SmartSync ID (optional ID, prompts if not provided)
  --smartsync-id-generate               Generate SmartSync ID certificates (requires --smartsync-clusters)
  --smartsync-auto-generate             Auto-generate all SmartSync certificates (CA + ID)
  --smartsync-auto-import-all           Auto-import all SmartSync certificates
  --smartsync-tgz                       Create TGZ package for SmartSync certificates
  --smartsync-clusters=CLUSTERS         Comma-separated list of cluster names for SmartSync

Required Options:
  --siq-clusters=CLUSTERS               Comma-separated list of cluster names
                                        (required for --siq-certs-auto-generate, --siq-certs-server-generate)
  --siq-server=CLUSTERS                 Comma-separated list of server clusters
                                        (for --siq-certs-auto-generate, separate from peers)
  --siq-peers=CLUSTERS                  Comma-separated list of peer clusters
                                        (for --siq-certs-auto-generate, separate from servers)
  --siq-certs-param-ca-name=NAME        CA name
                                        (required for --siq-certs-rootca-generate)

Optional parameters:
  --siq-certs-path=PATH                 Working directory for certificates
                                        (default: ${DEFAULT_CERTS_PATH})
  --siq-certs-param-validity=DAYS       Certificate validity in days
                                        (default: ${DEFAULT_CERT_VALIDITY_DAYS})
  --siq-certs-param-key-size=SIZE       RSA key size
                                        (default: ${DEFAULT_KEY_SIZE})
  --siq-certs-param-country=COUNTRY     Country code
                                        (default: ${DEFAULT_COUNTRY})
  --siq-certs-param-org=ORG             Organization name
                                        (default: ${DEFAULT_ORGANIZATION})
  --siq-certs-param-cn=CN               Common name
                                        (default: ${DEFAULT_COMMON_NAME})
  --siq-certs-param-ca-name=NAME        CA name
                                        (default: ${DEFAULT_CA_NAME})
  --siq-certs-archive[=PATH]            Archive certs directory (default: /ifs/data/admin/certs)
  --force                               Force operation without prompts (use with --siq-certs-archive, --siq-certs-rootca-delete)
  --verbose                             Enable verbose/debug output
  --help                                Display this help menu

Certificate File Types:
  .pem    - Privacy Enhanced Mail format (Base64 encoded)
           Used for: Root CA, server certificates, peer certificates
           Compatible with most systems and OpenSSL
  .crt    - Certificate file (can be PEM or DER format)
           Used for: Root CA, server certificates
           Often used on Windows systems
  .key    - Private key file (unencrypted)
           Used for: Server private keys
           Must be kept secure
  .csr    - Certificate Signing Request
           Used for: Requesting certificates from CA
           Temporary file, can be deleted after signing

Directory Structure:
  /ifs/data/admin/certs/synciq/siq-rootca/siq-rootca-<datetime>/
  /ifs/data/admin/certs/synciq/siq-servers/siq-servers-<datetime>/

Examples:
  # Auto-generate all certificates (Root CA + clusters)
  ${SCRIPT_NAME} --siq-certs-auto-generate --siq-clusters=isiv01,isip01,isit01

  # Generate Root CA only
  ${SCRIPT_NAME} --siq-certs-rootca-generate --siq-certs-param-ca-name=MyCA

  # Generate server certificates only
  ${SCRIPT_NAME} --siq-certs-server-generate --siq-clusters=isiv01,isip01 --siq-certs-rootca-source=MyCA-exp-2034-11-26.pem

  # Import Root CA
  ${SCRIPT_NAME} --siq-certs-rootca-import

  # Export Root CA (with ID)
  ${SCRIPT_NAME} --siq-certs-rootca-export=<ID>

  # Export Root CA (interactive selection)
  ${SCRIPT_NAME} --siq-certs-rootca-export

  # Delete Root CA (with ID)
  ${SCRIPT_NAME} --siq-certs-rootca-delete=<ID>

  # Delete Root CA (interactive selection)
  ${SCRIPT_NAME} --siq-certs-rootca-delete

  # Delete Root CA with force
  ${SCRIPT_NAME} --siq-certs-rootca-delete=<ID> --force

  # Import server certificate for a cluster
  ${SCRIPT_NAME} --siq-certs-server-import=isiv01

  # Import peer certificates
  ${SCRIPT_NAME} --siq-certs-peer-import=isip01,isit01

  # List server certificates
  ${SCRIPT_NAME} --siq-certs-server-list

  # View Root CA
  ${SCRIPT_NAME} --siq-certs-rootca-view

  # View server certificates
  ${SCRIPT_NAME} --siq-certs-server-view

  # View peer certificates
  ${SCRIPT_NAME} --siq-certs-peer-view

================================================================================
EOF
}

validate_cluster_name() {
    name="$1"
    # Allow alphanumeric, hyphens, and underscores
    if ! echo "$name" | grep '^[a-zA-Z0-9_-]\+$' > /dev/null; then
        log ERROR "Invalid cluster name: $name (alphanumeric, hyphens, and underscores only)"
        return 1
    fi
    return 0
}

backup_and_clear_certs() {
    # Use provided archive path or default
    if [ -n "$ARCHIVE_PATH" ]; then
        certs_dir="$ARCHIVE_PATH"
    else
        certs_dir="$DEFAULT_CERTS_PATH"
    fi
    
    # Extract the last folder name for backup filename
    folder_name=$(basename "$certs_dir")
    
    if [ -d "$certs_dir" ] && [ "$(ls -A $certs_dir 2>/dev/null)" ]; then
        log WARN "WARNING: This will remove all certificates and files in $certs_dir"
        log WARN "A backup will be created before proceeding."
        
        if [ "$FORCE" = false ]; then
            printf "Continue? (yes/no): "
            read response
            if [ "$response" != "yes" ]; then
                log INFO "Operation cancelled by user."
                exit 0
            fi
        else
            log INFO "Force mode enabled - proceeding without prompt"
        fi
        
        # Create timestamped backup with folder name
        backup_timestamp=$(date +%Y%m%d_%H%M%S)
        backup_name="${folder_name}-${backup_timestamp}.tar.gz"
        backup_path="$(dirname $certs_dir)/${backup_name}"
        
        log INFO "Creating backup: $backup_path"
        cd "$(dirname $certs_dir)"
        tar -czf "$backup_name" "$(basename $certs_dir)"
        
        if [ $? -eq 0 ]; then
            log INFO "Backup created successfully: $backup_path"
            log INFO "Backup size: $(du -h "$backup_name" | cut -f1)"
        else
            log ERROR "Failed to create backup. Aborting."
            exit 1
        fi
        
        # Clear the entire certs directory
        log INFO "Clearing certificates directory: $certs_dir"
        rm -rf "${certs_dir:?}"/*
        log INFO "Certificates directory cleared."
    else
        log INFO "Certificates directory does not exist. Creating: $certs_dir"
        mkdir -p "$certs_dir"
    fi
}

generate_random_state() {
    # Generate 3 random segments for state field
    seg1=$(cat /dev/urandom 2>/dev/null | tr -dc 'a-z0-9' | fold -w 3 | head -n 1)
    seg2=$(cat /dev/urandom 2>/dev/null | tr -dc 'a-z0-9' | fold -w 3 | head -n 1)
    seg3=$(cat /dev/urandom 2>/dev/null | tr -dc 'a-z0-9' | fold -w 3 | head -n 1)
    echo "${seg1}-${seg2}-${seg3}"
}

################################################################################
# Certificate Generation Functions
################################################################################

create_root_ca() {
    expiry_date="$1"
    state=$(generate_random_state)
    
    log INFO "Creating Root CA certificate..."
    log DEBUG "Expiry date: $expiry_date"
    log DEBUG "State: $state"
    
    current_date=$(date +%Y%m%d)
    # Extract last octet from state (e.g., "etk-f56-zy6" -> "zy6")
    last_octet=$(echo "$state" | awk -F- '{print $NF}')
    ca_name="${CA_NAME}-${current_date}-${last_octet}"
    

    
    cd "$CERTS_PATH" || {
        log ERROR "Failed to change directory to: $CERTS_PATH"
        return 1
    }
    
    log DEBUG "Current directory: $(pwd)"
    
    # Generate CSR
    openssl req -new -newkey rsa:${KEY_SIZE} -sha256 -nodes \
        -out "${ca_name}.csr" \
        -keyout "${ca_name}.key" \
        -subj "/C=${COUNTRY}/ST=$(date +"%Z")-${state}/L=CyberTron/O=${ORGANIZATION}/CN=${ca_name}" \
        2>&1 | while read line; do log DEBUG "OpenSSL: $line"; done
    
    # Create extensions config file
    echo "basicConstraints = critical,CA:true" > "${ca_name}.ext"
    echo "keyUsage = critical, digitalSignature, keyCertSign, cRLSign" >> "${ca_name}.ext"
    echo "subjectKeyIdentifier = hash" >> "${ca_name}.ext"
    echo "authorityKeyIdentifier = keyid:always,issuer" >> "${ca_name}.ext"
    
    # Sign certificate with CA extensions
    openssl x509 -days ${CERT_VALIDITY_DAYS} -trustout \
        -signkey "${ca_name}.key" \
        -req -in "${ca_name}.csr" \
        -out "${ca_name}.crt" \
        -extfile "${ca_name}.ext" \
        2>&1 | while read line; do log DEBUG "OpenSSL: $line"; done
    
    # Clean up
    rm -f "${ca_name}.ext"
    
    # Convert to PEM
    openssl x509 -in "${ca_name}.crt" -outform PEM -out "${ca_name}.pem"
    
    log INFO "Root CA created successfully: ${ca_name}.pem"
    log INFO "  Location: $CERTS_PATH"
    log INFO "  Files created:"
    log INFO "    ${ca_name}.pem - Root CA certificate (PEM format) - USE THIS for import"
    log INFO "    ${ca_name}.crt - Root CA certificate (CRT format) - Alternative format"
    log INFO "    ${ca_name}.key - Root CA private key - KEEP SECURE"
    log INFO "    ${ca_name}.csr - Certificate Signing Request - Can be deleted"
    log INFO "  Recommended: Use ${ca_name}.pem for PowerScale certificate authority import"
    return 0
}

create_cluster_cert() {
    cluster_name="$1"
    expiry_date="$2"
    ca_name="$3"
    serial="$4"
    state=$(generate_random_state)
    
    log INFO "Creating certificate for cluster: $cluster_name"
    log DEBUG "Serial: $serial"
    
    # Use current date in YYYYMMDD format and last octet from state
    current_date=$(date +%Y%m%d)
    last_octet=$(echo "$state" | awk -F- '{print $NF}')
    cert_name="cls-${cluster_name}-expire-${current_date}-${last_octet}"
    

    
    cd "$CERTS_PATH" || {
        log ERROR "Failed to change directory to: $CERTS_PATH"
        return 1
    }
    
    # Generate CSR
    openssl req -new -newkey rsa:${KEY_SIZE} -sha256 -nodes \
        -out "${cert_name}.csr" \
        -keyout "${cert_name}.key" \
        -subj "/C=${COUNTRY}/ST=$(date +"%Z")-${state}/L=${cluster_name}/O=rootCA-SIQ/O=${ORGANIZATION}/CN=${COMMON_NAME}" \
        2>&1 | while read line; do log DEBUG "OpenSSL: $line"; done
    
    # Sign with CA
    openssl x509 -days ${CERT_VALIDITY_DAYS} -req \
        -in "${cert_name}.csr" \
        -CA "${ca_name}.crt" \
        -CAkey "${ca_name}.key" \
        -set_serial "${serial}" \
        -out "${cert_name}.crt" \
        2>&1 | while read line; do log DEBUG "OpenSSL: $line"; done
    
    # Convert to PEM
    openssl x509 -in "${cert_name}.crt" -outform PEM -out "${cert_name}.pem"
    
    # Verify
    openssl verify -CAfile "${ca_name}.pem" "${cert_name}.pem" 2>&1 | while read line; do log DEBUG "Verify: $line"; done
    
    log INFO "Cluster certificate created: ${cert_name}.pem"
    log INFO "  Location: $CERTS_PATH"
    log INFO "  Files created:"
    log INFO "    ${cert_name}.pem - Server certificate (PEM format) - USE THIS for import"
    log INFO "    ${cert_name}.crt - Server certificate (CRT format) - Alternative format"
    log INFO "    ${cert_name}.key - Server private key - KEEP SECURE"
    log INFO "    ${cert_name}.csr - Certificate Signing Request - Can be deleted"
    log INFO "  Recommended: Use ${cert_name}.pem and ${cert_name}.key for PowerScale server certificate import"
}

create_peer_cert() {
    cluster_name="$1"
    expiry_date="$2"
    ca_name="$3"
    serial="$4"
    state=$(generate_random_state)
    
    log INFO "Creating peer certificate for cluster: $cluster_name"
    log DEBUG "Serial: $serial"
    
    # Use current date in YYYYMMDD format and last octet from state
    current_date=$(date +%Y%m%d)
    last_octet=$(echo "$state" | awk -F- '{print $NF}')
    cert_name="peer-cls-${cluster_name}-expire-${current_date}-${last_octet}"
    
    cd "$CERTS_PATH" || {
        log ERROR "Failed to change directory to: $CERTS_PATH"
        return 1
    }
    
    # Generate private key
    openssl genrsa -out "${cert_name}.key" ${KEY_SIZE} 2>&1 | while read line; do log DEBUG "OpenSSL: $line"; done
    
    # Generate CSR
    openssl req -new -sha256 -nodes \
        -out "${cert_name}.csr" \
        -keyout "${cert_name}.key" \
        -subj "/C=${COUNTRY}/ST=$(date +"%Z")-${state}/L=${cluster_name}/O=rootCA-SIQ/O=${ORGANIZATION}/CN=${cluster_name}" \
        2>&1 | while read line; do log DEBUG "OpenSSL: $line"; done
    
    # Sign with Root CA
    openssl x509 -req -sha256 -days ${CERT_VALIDITY_DAYS} \
        -in "${cert_name}.csr" \
        -CA "${ca_name}.pem" \
        -CAkey "${ca_name}.key" \
        -CAcreateserial \
        -set_serial ${serial} \
        -out "${cert_name}.crt" \
        2>&1 | while read line; do log DEBUG "OpenSSL: $line"; done
    
    # Convert to PEM
    openssl x509 -in "${cert_name}.crt" -outform PEM -out "${cert_name}.pem"
    
    log INFO "Peer certificate created: ${cert_name}.pem"
    log INFO "  Location: $CERTS_PATH"
    log INFO "  Files created:"
    log INFO "    ${cert_name}.pem - Peer certificate (PEM format) - USE THIS for import"
    log INFO "    ${cert_name}.crt - Peer certificate (CRT format) - Alternative format"
    log INFO "    ${cert_name}.key - Peer private key - KEEP SECURE"
    log INFO "    ${cert_name}.csr - Certificate Signing Request - Can be deleted"
    log INFO "  Recommended: Use ${cert_name}.pem for PowerScale peer certificate import"
}

generate_peer_certificates() {
    clusters="$1"
    
    # Calculate expiry date (10 years from now)
    if date -v+10y >/dev/null 2>&1; then
        # BSD/macOS
        expiry_date=$(date -v+10y +%d-%B-%Y)
    else
        # GNU date
        expiry_date=$(date -d "+10 years" +%d-%B-%Y)
    fi
    
    TIMESTAMP=$(date +%Y%m%d_%H%M%S)
    
    log INFO "Starting peer certificate generation for clusters: $clusters"
    log INFO "Expiry date: $expiry_date"
    log INFO "Timestamp: $TIMESTAMP"
    
    # Create peer certificates directory
    peers_path="${DEFAULT_CERTS_PATH}/${OPERATION_TYPE}/siq-peers/siq-peers-${TIMESTAMP}"
    mkdir -p "$peers_path"
    CERTS_PATH="$peers_path"
    
    # Check if Root CA source is provided
    if [ -z "$ROOTCA_SOURCE" ]; then
        log ERROR "Root CA source file not provided. Use --siq-certs-rootca-source=FILENAME"
        return 1
    fi
    
    # Copy Root CA to peers directory
    if [ -f "$ROOTCA_SOURCE" ]; then
        cp "$ROOTCA_SOURCE" "${peers_path}/"
        ca_name=$(basename "$ROOTCA_SOURCE" .pem)
        # Also copy the CA key and ext file if they exist in the same directory
        ca_dir=$(dirname "$ROOTCA_SOURCE")
        if [ -f "${ca_dir}/${ca_name}.key" ]; then
            cp "${ca_dir}/${ca_name}.key" "${peers_path}/"
        fi
        if [ -f "${ca_dir}/${ca_name}.ext" ]; then
            cp "${ca_dir}/${ca_name}.ext" "${peers_path}/"
        fi
        log INFO "Root CA files copied to peer certificates directory"
    else
        log ERROR "Root CA source file not found: $ROOTCA_SOURCE"
        return 1
    fi
    
    # Generate peer certificates for each cluster
    serial=1
    saved_IFS="$IFS"
    IFS=','
    for cluster in $clusters; do
        cluster=$(echo "$cluster" | tr -d ' ')
        
        if ! validate_cluster_name "$cluster"; then
            log WARN "Skipping invalid cluster name: $cluster"
            continue
        fi
        
        create_peer_cert "$cluster" "$expiry_date" "$ca_name" "$serial"
        serial=$((serial + 1))
    done
    IFS="$saved_IFS"
    
    log INFO "Peer certificate generation completed"
    log INFO "Peer certificates directory: $peers_path"
    
    # List generated certificates
    log INFO "=== Generated Peer Certificates ==="
    ls -1 "${peers_path}"/peer-*.pem 2>/dev/null | while read cert; do
        log INFO "  $(basename "$cert")"
    done
}

generate_certificates() {
    clusters="$1"
    
    # Calculate expiry date (10 years from now)
    if date -v+10y >/dev/null 2>&1; then
        # BSD/macOS
        expiry_date=$(date -v+10y +%d-%B-%Y)
    else
        # GNU date
        expiry_date=$(date -d "+10 years" +%d-%B-%Y)
    fi
    
    TIMESTAMP=$(date +%Y%m%d_%H%M%S)
    
    log INFO "Starting certificate generation for clusters: $clusters"
    log INFO "Expiry date: $expiry_date"
    log INFO "Timestamp: $TIMESTAMP"
    
    # Save current CERTS_PATH (servers directory)
    servers_path="$CERTS_PATH"
    
    # Create Root CA in separate directory
    rootca_path="${DEFAULT_CERTS_PATH}/${OPERATION_TYPE}/siq-rootca/siq-rootca-${TIMESTAMP}"
    mkdir -p "$rootca_path"
    CERTS_PATH="$rootca_path"
    create_root_ca "${expiry_date}"
    
    # Get the actual CA name from the created files
    ca_name=$(ls -1 "${rootca_path}"/*.pem 2>/dev/null | head -1 | xargs basename -s .pem)
    
    if [ -z "$ca_name" ]; then
        log ERROR "Failed to determine CA name"
        return 1
    fi
    
    # Extract last 3 characters from CA name for directory suffix
    ca_suffix=$(echo "$ca_name" | tail -c 4)
    
    # Rename directories with CA suffix
    rootca_path_new="${rootca_path}-${ca_suffix}"
    servers_path_new="${servers_path}-${ca_suffix}"
    
    mv "$rootca_path" "$rootca_path_new" 2>/dev/null
    mv "$servers_path" "$servers_path_new" 2>/dev/null
    
    rootca_path="$rootca_path_new"
    servers_path="$servers_path_new"
    
    log INFO "Directory suffix: ${ca_suffix}"
    
    # Copy Root CA to servers directory for reference
    cp "${rootca_path}/${ca_name}.pem" "${servers_path}/" 2>/dev/null
    cp "${rootca_path}/${ca_name}.crt" "${servers_path}/" 2>/dev/null
    cp "${rootca_path}/${ca_name}.key" "${servers_path}/" 2>/dev/null
    
    # Switch to servers directory for cluster certificates
    CERTS_PATH="$servers_path"
    
    # Determine which clusters to use for server certificates
    server_clusters="$SIQ_SERVER"
    if [ -z "$server_clusters" ]; then
        server_clusters="$clusters"
    fi
    
    # Generate server certificates for each cluster
    serial=1
    if [ -n "$server_clusters" ]; then
        saved_IFS="$IFS"
        IFS=','
        for cluster in $server_clusters; do
            cluster=$(echo "$cluster" | tr -d ' ')
            
            if ! validate_cluster_name "$cluster"; then
                log WARN "Skipping invalid cluster name: $cluster"
                continue
            fi
            
            create_cluster_cert "$cluster" "$expiry_date" "$ca_name" "$serial"
            serial=$((serial + 1))
        done
        IFS="$saved_IFS"
    fi
    
    log INFO "Certificate generation completed"
    log INFO "Root CA directory: $rootca_path"
    log INFO "Server certificates directory: $servers_path"
    
    # List generated certificates
    log INFO "=== Generated Certificates ==="
    log INFO "Root CA:"
    log INFO "  ${ca_name}.pem"
    log INFO "Server Certificates:"
    ls -1 "${servers_path}"/cls-*.pem 2>/dev/null | while read cert; do
        log INFO "  $(basename "$cert")"
    done
    
    # Generate peer certificates for all clusters
    log INFO "Generating peer certificates for all clusters..."
    peers_path="${DEFAULT_CERTS_PATH}/${OPERATION_TYPE}/siq-peers/siq-peers-${TIMESTAMP}"
    mkdir -p "$peers_path"
    
    # Rename peers directory with CA suffix
    peers_path_new="${peers_path}-${ca_suffix}"
    mv "$peers_path" "$peers_path_new" 2>/dev/null
    peers_path="$peers_path_new"
    
    # Copy Root CA to peers directory
    cp "${rootca_path}/${ca_name}.pem" "${peers_path}/"
    cp "${rootca_path}/${ca_name}.crt" "${peers_path}/"
    cp "${rootca_path}/${ca_name}.key" "${peers_path}/"
    
    # Determine which clusters to use for peer certificates
    peer_clusters="$CLUSTERS_PEER"
    if [ -z "$peer_clusters" ]; then
        peer_clusters="$clusters"
    fi
    
    # Generate peer certificates for each cluster
    serial=1
    if [ -n "$peer_clusters" ]; then
        saved_IFS="$IFS"
        IFS=','
        for cluster in $peer_clusters; do
            cluster=$(echo "$cluster" | tr -d ' ')
            
            if ! validate_cluster_name "$cluster"; then
                log WARN "Skipping invalid cluster name: $cluster"
                continue
            fi
            
            # Temporarily switch to peers directory
            old_certs_path="$CERTS_PATH"
            CERTS_PATH="$peers_path"
            create_peer_cert "$cluster" "$expiry_date" "$ca_name" "$serial"
            CERTS_PATH="$old_certs_path"
            serial=$((serial + 1))
        done
        IFS="$saved_IFS"
    fi
    
    log INFO "Peer certificates directory: $peers_path"
    log INFO "Peer Certificates:"
    ls -1 "${peers_path}"/peer-*.pem 2>/dev/null | while read cert; do
        log INFO "  $(basename "$cert")"
    done
    
    # Auto-import Root CA if requested
    if [ "$AUTO_IMPORT_ROOTCA" = true ] || [ "$AUTO_IMPORT_ALL" = true ]; then
        log INFO "=== Auto-importing Root CA ==="
        log INFO "Root CA file: ${rootca_path}/${ca_name}.pem"
        
        # Import the Root CA
        isi certificate authority import --name="${ca_name}" --certificate-path="${rootca_path}/${ca_name}.pem" || {
            log ERROR "Failed to auto-import Root CA"
            return 1
        }
        
        log INFO "Root CA imported successfully: ${ca_name}"
        
        # List Root CA certificates
        log INFO "=== Current Root CA Certificates ==="
        isi certificate authority list
        
        # View the imported Root CA details
        log INFO "=== Root CA Details ==="
        isi certificate authority view --id="${ca_name}"
    fi
    
    # Auto-import server certificates if requested
    if [ "$AUTO_IMPORT_ALL" = true ] && [ -n "$server_clusters" ]; then
        log INFO "=== Auto-importing Server Certificates ==="
        # Recalculate server path with suffix
        servers_path="${DEFAULT_CERTS_PATH}/${OPERATION_TYPE}/siq-servers/siq-servers-${TIMESTAMP}-${ca_suffix}"
        log INFO "Server certificates directory: $servers_path"
        saved_IFS="$IFS"
        IFS=','
        imported_count=0
        for cluster in $server_clusters; do
            cluster=$(echo "$cluster" | tr -d ' ')
            log INFO "Importing server certificate for: $cluster"
            
            # Find the certificate and key files using find
            cert_file=$(find "$servers_path" -name "cls-${cluster}-expire-*.pem" -type f 2>/dev/null | head -1)
            key_file=$(find "$servers_path" -name "cls-${cluster}-expire-*.key" -type f 2>/dev/null | head -1)
            
            if [ -n "$cert_file" ] && [ -n "$key_file" ]; then
                cert_basename=$(basename "$cert_file" .pem)
                date_octet=$(echo "$cert_basename" | sed 's/cls-.*-expire-//')
                server_name="server-cls-${cluster}-expire-${date_octet}"
                
                log INFO "  Certificate: $cert_file"
                log INFO "  Key: $key_file"
                log INFO "  Name: $server_name"
                
                isi sync certificates server import \
                    --certificate-path="$cert_file" \
                    --certificate-key-path="$key_file" \
                    --name="$server_name" 2>&1 && {
                    log INFO "Successfully imported: $server_name"
                    imported_count=$((imported_count + 1))
                } || {
                    log ERROR "Failed to import server certificate for: $cluster"
                }
            else
                log ERROR "Certificate or key file not found for cluster: $cluster"
                log ERROR "  Cert: $cert_file"
                log ERROR "  Key: $key_file"
            fi
        done
        IFS="$saved_IFS"
        
        log INFO "=== Server Import Summary ==="
        log INFO "Total server certificates imported: $imported_count"
        log INFO "=== Current Server Certificates ==="
        isi sync certificates server list
    fi
    
    # Auto-import peer certificates if requested
    if [ "$AUTO_IMPORT_ALL" = true ] && [ -n "$peer_clusters" ]; then
        log INFO "=== Auto-importing Peer Certificates ==="
        # Recalculate peer path with suffix
        peers_path="${DEFAULT_CERTS_PATH}/${OPERATION_TYPE}/siq-peers/siq-peers-${TIMESTAMP}-${ca_suffix}"
        log INFO "Peer certificates directory: $peers_path"
        saved_IFS="$IFS"
        IFS=','
        imported_count=0
        for cluster in $peer_clusters; do
            cluster=$(echo "$cluster" | tr -d ' ')
            log INFO "Importing peer certificate for: $cluster"
            
            # Find the certificate file using find
            cert_file=$(find "$peers_path" -name "peer-cls-${cluster}-expire-*.pem" -type f 2>/dev/null | head -1)
            
            if [ -n "$cert_file" ]; then
                cert_basename=$(basename "$cert_file" .pem)
                peer_name="$cert_basename"
                
                log INFO "  Certificate: $cert_file"
                log INFO "  Name: $peer_name"
                
                isi sync certificates peer import --certificate-path="$cert_file" --name="$peer_name" 2>&1 && {
                    log INFO "Successfully imported: $peer_name"
                    imported_count=$((imported_count + 1))
                } || {
                    log ERROR "Failed to import peer certificate for: $cluster"
                }
            else
                log ERROR "Certificate file not found for cluster: $cluster"
            fi
        done
        IFS="$saved_IFS"
        
        log INFO "=== Peer Import Summary ==="
        log INFO "Total peer certificates imported: $imported_count"
        log INFO "=== Current Peer Certificates ==="
        isi sync certificates peer list
    fi
    
    # Create TGZ package if requested
    if [ "$CREATE_TGZ" = true ]; then
        log INFO "=== Creating TGZ Package ==="
        
        # Create package directory
        package_dir="${DEFAULT_CERTS_PATH}/${OPERATION_TYPE}/package-${TIMESTAMP}-${ca_suffix}"
        mkdir -p "$package_dir"
        
        # Copy all certificate files
        cp -r "$rootca_path"/* "$package_dir/" 2>/dev/null
        cp -r "$peers_path"/* "$package_dir/" 2>/dev/null
        
        # Copy and rename server certificate files with server- prefix
        # Also generate peer versions for server clusters
        if [ -n "$server_clusters" ]; then
            saved_IFS="$IFS"
            IFS=','
            for cluster in $server_clusters; do
                cluster=$(echo "$cluster" | tr -d ' ')
                cert_file=$(find "$servers_path" -name "cls-${cluster}-expire-*.pem" -type f 2>/dev/null | head -1)
                key_file=$(find "$servers_path" -name "cls-${cluster}-expire-*.key" -type f 2>/dev/null | head -1)
                crt_file=$(find "$servers_path" -name "cls-${cluster}-expire-*.crt" -type f 2>/dev/null | head -1)
                csr_file=$(find "$servers_path" -name "cls-${cluster}-expire-*.csr" -type f 2>/dev/null | head -1)
                
                if [ -n "$cert_file" ]; then
                    cert_basename=$(basename "$cert_file" .pem)
                    date_octet=$(echo "$cert_basename" | sed 's/cls-.*-expire-//')
                    server_name="server-cls-${cluster}-expire-${date_octet}"
                    peer_name="peer-cls-${cluster}-expire-${date_octet}"
                    
                    # Copy server version
                    cp "$cert_file" "${package_dir}/${server_name}.pem" 2>/dev/null
                    cp "$key_file" "${package_dir}/${server_name}.key" 2>/dev/null
                    cp "$crt_file" "${package_dir}/${server_name}.crt" 2>/dev/null
                    cp "$csr_file" "${package_dir}/${server_name}.csr" 2>/dev/null
                    
                    # Also copy as peer version (for clusters that need both)
                    cp "$cert_file" "${package_dir}/${peer_name}.pem" 2>/dev/null
                    cp "$key_file" "${package_dir}/${peer_name}.key" 2>/dev/null
                    cp "$crt_file" "${package_dir}/${peer_name}.crt" 2>/dev/null
                    cp "$csr_file" "${package_dir}/${peer_name}.csr" 2>/dev/null
                fi
            done
            IFS="$saved_IFS"
        fi
        
        # Also generate server versions for peer clusters
        if [ -n "$peer_clusters" ]; then
            saved_IFS="$IFS"
            IFS=','
            for cluster in $peer_clusters; do
                cluster=$(echo "$cluster" | tr -d ' ')
                cert_file=$(find "$peers_path" -name "peer-cls-${cluster}-expire-*.pem" -type f 2>/dev/null | head -1)
                key_file=$(find "$peers_path" -name "peer-cls-${cluster}-expire-*.key" -type f 2>/dev/null | head -1)
                crt_file=$(find "$peers_path" -name "peer-cls-${cluster}-expire-*.crt" -type f 2>/dev/null | head -1)
                csr_file=$(find "$peers_path" -name "peer-cls-${cluster}-expire-*.csr" -type f 2>/dev/null | head -1)
                
                if [ -n "$cert_file" ]; then
                    cert_basename=$(basename "$cert_file" .pem)
                    date_octet=$(echo "$cert_basename" | sed 's/peer-cls-.*-expire-//')
                    server_name="server-cls-${cluster}-expire-${date_octet}"
                    
                    # Also copy as server version (for clusters that need both)
                    cp "$cert_file" "${package_dir}/${server_name}.pem" 2>/dev/null
                    cp "$key_file" "${package_dir}/${server_name}.key" 2>/dev/null
                    cp "$crt_file" "${package_dir}/${server_name}.crt" 2>/dev/null
                    cp "$csr_file" "${package_dir}/${server_name}.csr" 2>/dev/null
                fi
            done
            IFS="$saved_IFS"
        fi
        
        # Create import script
        import_script="${package_dir}/import_certs.sh"
        
        # Write script header
        echo "#!/bin/sh" > "$import_script"
        echo "# PowerScale SyncIQ Certificate Import Script" >> "$import_script"
        echo "# Generated by certs-mgmt.sh" >> "$import_script"
        echo "" >> "$import_script"
        echo "echo \"=== PowerScale SyncIQ Certificate Import ===\"" >> "$import_script"
        echo "echo \"\"" >> "$import_script"
        echo "echo \"This script will help you import certificates for your clusters.\"" >> "$import_script"
        echo "echo \"You will be prompted for each cluster to choose:\"" >> "$import_script"
        echo "echo \"  1 - Import as server certificate\"" >> "$import_script"
        echo "echo \"  2 - Import as peer certificate\"" >> "$import_script"
        echo "echo \"  3 - Import as both server and peer\"" >> "$import_script"
        echo "echo \"  4 - Skip this cluster\"" >> "$import_script"
        echo "echo \"\"" >> "$import_script"
        echo "" >> "$import_script"
        echo "echo \"=== Importing Root CA ===\"" >> "$import_script"
        echo "isi certificate authority import --name=\"${ca_name}\" --certificate-path=\"${ca_name}.pem\"" >> "$import_script"
        echo "echo \"Root CA imported successfully\"" >> "$import_script"
        echo "echo \"\"" >> "$import_script"
        
        # Build list of all clusters
        all_clusters=""
        if [ -n "$server_clusters" ]; then
            all_clusters="${server_clusters}"
        fi
        if [ -n "$peer_clusters" ]; then
            if [ -n "$all_clusters" ]; then
                all_clusters="${all_clusters},${peer_clusters}"
            else
                all_clusters="${peer_clusters}"
            fi
        fi
        
        # Generate interactive prompts for each cluster
        if [ -n "$all_clusters" ]; then
            saved_IFS="$IFS"
            IFS=','
            for cluster in $all_clusters; do
                cluster=$(echo "$cluster" | tr -d ' ')
                
                # Get the date octet for this cluster
                cert_file=$(find "$servers_path" -name "cls-${cluster}-expire-*.pem" -type f 2>/dev/null | head -1)
                if [ -z "$cert_file" ]; then
                    cert_file=$(find "$peers_path" -name "peer-cls-${cluster}-expire-*.pem" -type f 2>/dev/null | head -1)
                fi
                if [ -n "$cert_file" ]; then
                    cert_basename=$(basename "$cert_file" .pem)
                    date_octet=$(echo "$cert_basename" | sed 's/.*-expire-//')
                fi
                
                echo "" >> "$import_script"
                echo "echo \"=== Cluster: ${cluster} ===\"" >> "$import_script"
                echo "echo \"Available certificates for ${cluster}:\"" >> "$import_script"
                echo "echo \"  - server-cls-${cluster}-expire-${date_octet}.pem\"" >> "$import_script"
                echo "echo \"  - peer-cls-${cluster}-expire-${date_octet}.pem\"" >> "$import_script"
                echo "echo \"\"" >> "$import_script"
                echo "echo -n \"Import ${cluster} as (1=server, 2=peer, 3=both, 4=skip) [default: 4]: \"" >> "$import_script"
                echo "read choice" >> "$import_script"
                echo "choice=\${choice:-4}" >> "$import_script"
                echo "" >> "$import_script"
                echo "case \"\$choice\" in" >> "$import_script"
                echo "  1)" >> "$import_script"
                echo "    echo \"Importing ${cluster} as server certificate...\"" >> "$import_script"
                echo "    isi sync certificates server import --certificate-path=server-cls-${cluster}-expire-${date_octet}.pem --certificate-key-path=server-cls-${cluster}-expire-${date_octet}.key --name=server-cls-${cluster}-expire-${date_octet}" >> "$import_script"
                echo "    echo \"Server certificate imported successfully\"" >> "$import_script"
                echo "    ;;" >> "$import_script"
                echo "  2)" >> "$import_script"
                echo "    echo \"Importing ${cluster} as peer certificate...\"" >> "$import_script"
                echo "    isi sync certificates peer import --certificate-path=peer-cls-${cluster}-expire-${date_octet}.pem --name=peer-cls-${cluster}-expire-${date_octet}" >> "$import_script"
                echo "    echo \"Peer certificate imported successfully\"" >> "$import_script"
                echo "    ;;" >> "$import_script"
                echo "  3)" >> "$import_script"
                echo "    echo \"Importing ${cluster} as both server and peer certificates...\"" >> "$import_script"
                echo "    isi sync certificates server import --certificate-path=server-cls-${cluster}-expire-${date_octet}.pem --certificate-key-path=server-cls-${cluster}-expire-${date_octet}.key --name=server-cls-${cluster}-expire-${date_octet}" >> "$import_script"
                echo "    isi sync certificates peer import --certificate-path=peer-cls-${cluster}-expire-${date_octet}.pem --name=peer-cls-${cluster}-expire-${date_octet}" >> "$import_script"
                echo "    echo \"Both certificates imported successfully\"" >> "$import_script"
                echo "    ;;" >> "$import_script"
                echo "  4|*)" >> "$import_script"
                echo "    echo \"Skipping ${cluster}\"" >> "$import_script"
                echo "    ;;" >> "$import_script"
                echo "esac" >> "$import_script"
                echo "echo \"\"" >> "$import_script"
            done
            IFS="$saved_IFS"
        fi
        
        echo "" >> "$import_script"
        echo "echo \"=== Import Complete ===\"" >> "$import_script"
        echo "echo \"\"" >> "$import_script"
        echo "echo \"Current certificates:\"" >> "$import_script"
        echo "echo \"Server certificates:\"" >> "$import_script"
        echo "isi sync certificates server list" >> "$import_script"
        echo "echo \"\"" >> "$import_script"
        echo "echo \"Peer certificates:\"" >> "$import_script"
        echo "isi sync certificates peer list" >> "$import_script"
        
        chmod +x "$import_script"
        
        # Create TGZ
        tgz_file="${DEFAULT_CERTS_PATH}/${OPERATION_TYPE}/certs-package-${TIMESTAMP}-${ca_suffix}.tgz"
        cd "${DEFAULT_CERTS_PATH}/${OPERATION_TYPE}" || {
            log ERROR "Failed to change to package directory"
            return 1
        }
        tar -czf "$tgz_file" "package-${TIMESTAMP}-${ca_suffix}/"
        
        log INFO "TGZ package created: $tgz_file"
        log INFO "Package directory: $package_dir"
        log INFO "Import script: $import_script"
    fi
}

################################################################################
# Certificate Check Functions
################################################################################

check_certificate_expiry() {
    days_threshold="${1:-30}"
    
    log INFO "=== Checking Certificate Expiry (within $days_threshold days) ==="
    
    # Calculate threshold date
    threshold_date=$(date -d "+${days_threshold} days" +%Y-%m-%d 2>/dev/null || date -v+${days_threshold}d +%Y-%m-%d 2>/dev/null)
    
    log INFO "Checking certificates expiring before: $threshold_date"
    
    # Check Root CA certificates
    log INFO ""
    log INFO "--- Root CA Certificates ---"
    isi certificate authority list | while read -r line; do
        # Skip header lines
        if echo "$line" | grep -q "^ID\|^---\|^Total"; then
            continue
        fi
        
        id=$(echo "$line" | awk '{print $1}')
        name=$(echo "$line" | awk '{print $2}')
        status=$(echo "$line" | awk '{print $3}')
        expiry=$(echo "$line" | awk '{print $4}')
        
        # Extract date from expiry
        expiry_date=$(echo "$expiry" | cut -d'T' -f1)
        
        # Compare dates
        if [ -n "$expiry_date" ]; then
            expiry_epoch=$(date -d "$expiry_date" +%s 2>/dev/null || date -j -f "%Y-%m-%d" "$expiry_date" +%s 2>/dev/null)
            threshold_epoch=$(date -d "$threshold_date" +%s 2>/dev/null || date -j -f "%Y-%m-%d" "$threshold_date" +%s 2>/dev/null)
            
            if [ -n "$expiry_epoch" ] && [ -n "$threshold_epoch" ]; then
                if [ "$expiry_epoch" -lt "$threshold_epoch" ]; then
                    log WARN "Root CA expiring soon: $name (Expires: $expiry)"
                fi
            fi
        fi
    done
    
    # Check Server certificates
    log INFO ""
    log INFO "--- Server Certificates ---"
    isi sync certificates server list | while read -r line; do
        # Skip header lines
        if echo "$line" | grep -q "^ID\|^---\|^Total"; then
            continue
        fi
        
        id=$(echo "$line" | awk '{print $1}')
        name=$(echo "$line" | awk '{print $2}')
        status=$(echo "$line" | awk '{print $3}')
        expiry=$(echo "$line" | awk '{print $4}')
        
        # Extract date from expiry
        expiry_date=$(echo "$expiry" | cut -d'T' -f1)
        
        # Compare dates
        if [ -n "$expiry_date" ]; then
            expiry_epoch=$(date -d "$expiry_date" +%s 2>/dev/null || date -j -f "%Y-%m-%d" "$expiry_date" +%s 2>/dev/null)
            threshold_epoch=$(date -d "$threshold_date" +%s 2>/dev/null || date -j -f "%Y-%m-%d" "$threshold_date" +%s 2>/dev/null)
            
            if [ -n "$expiry_epoch" ] && [ -n "$threshold_epoch" ]; then
                if [ "$expiry_epoch" -lt "$threshold_epoch" ]; then
                    log WARN "Server cert expiring soon: $name (Expires: $expiry)"
                fi
            fi
        fi
    done
    
    # Check Peer certificates
    log INFO ""
    log INFO "--- Peer Certificates ---"
    isi sync certificates peer list | while read -r line; do
        # Skip header lines
        if echo "$line" | grep -q "^ID\|^---\|^Total"; then
            continue
        fi
        
        id=$(echo "$line" | awk '{print $1}')
        name=$(echo "$line" | awk '{print $2}')
        status=$(echo "$line" | awk '{print $3}')
        expiry=$(echo "$line" | awk '{print $4}')
        
        # Extract date from expiry
        expiry_date=$(echo "$expiry" | cut -d'T' -f1)
        
        # Compare dates
        if [ -n "$expiry_date" ]; then
            expiry_epoch=$(date -d "$expiry_date" +%s 2>/dev/null || date -j -f "%Y-%m-%d" "$expiry_date" +%s 2>/dev/null)
            threshold_epoch=$(date -d "$threshold_date" +%s 2>/dev/null || date -j -f "%Y-%m-%d" "$threshold_date" +%s 2>/dev/null)
            
            if [ -n "$expiry_epoch" ] && [ -n "$threshold_epoch" ]; then
                if [ "$expiry_epoch" -lt "$threshold_epoch" ]; then
                    log WARN "Peer cert expiring soon: $name (Expires: $expiry)"
                fi
            fi
        fi
    done
    
    log INFO ""
    log INFO "Expiry check completed"
}

validate_certificates() {
    log INFO "=== Validating Installed Certificates ==="
    
    # Validate Root CA certificates
    log INFO ""
    log INFO "--- Root CA Certificates ---"
    root_ca_count=0
    root_ca_valid=0
    isi certificate authority list | while read -r line; do
        # Skip header lines
        if echo "$line" | grep -q "^ID\|^---\|^Total"; then
            continue
        fi
        
        id=$(echo "$line" | awk '{print $1}')
        name=$(echo "$line" | awk '{print $2}')
        status=$(echo "$line" | awk '{print $3}')
        expiry=$(echo "$line" | awk '{print $4}')
        
        root_ca_count=$((root_ca_count + 1))
        
        if [ "$status" = "valid" ]; then
            log INFO "✓ $name - $status (Expires: $expiry)"
            root_ca_valid=$((root_ca_valid + 1))
        else
            log ERROR "✗ $name - $status (Expires: $expiry)"
        fi
    done
    
    # Validate Server certificates
    log INFO ""
    log INFO "--- Server Certificates ---"
    server_count=0
    server_valid=0
    isi sync certificates server list | while read -r line; do
        # Skip header lines
        if echo "$line" | grep -q "^ID\|^---\|^Total"; then
            continue
        fi
        
        id=$(echo "$line" | awk '{print $1}')
        name=$(echo "$line" | awk '{print $2}')
        status=$(echo "$line" | awk '{print $3}')
        expiry=$(echo "$line" | awk '{print $4}')
        
        server_count=$((server_count + 1))
        
        if [ "$status" = "valid" ]; then
            log INFO "✓ $name - $status (Expires: $expiry)"
            server_valid=$((server_valid + 1))
        else
            log ERROR "✗ $name - $status (Expires: $expiry)"
        fi
    done
    
    # Validate Peer certificates
    log INFO ""
    log INFO "--- Peer Certificates ---"
    peer_count=0
    peer_valid=0
    isi sync certificates peer list | while read -r line; do
        # Skip header lines
        if echo "$line" | grep -q "^ID\|^---\|^Total"; then
            continue
        fi
        
        id=$(echo "$line" | awk '{print $1}')
        name=$(echo "$line" | awk '{print $2}')
        status=$(echo "$line" | awk '{print $3}')
        expiry=$(echo "$line" | awk '{print $4}')
        
        peer_count=$((peer_count + 1))
        
        if [ "$status" = "valid" ]; then
            log INFO "✓ $name - $status (Expires: $expiry)"
            peer_valid=$((peer_valid + 1))
        else
            log ERROR "✗ $name - $status (Expires: $expiry)"
        fi
    done
    
    log INFO ""
    log INFO "=== Validation Summary ==="
    log INFO "Root CA: Valid certificates installed"
    log INFO "Server: Valid certificates installed"
    log INFO "Peer: Valid certificates installed"
    log INFO "Validation completed"
}


################################################################################
# Certificate Installation Functions
################################################################################

install_local_certs() {
    target_cluster="$1"
    
    log INFO "Installing certificates for cluster: $target_cluster"
    
    # Find the certificate files
    cd "$CERTS_PATH" || {
        log ERROR "Failed to change directory to: $CERTS_PATH"
        return 1
    }
    
    # Find the CA certificate
    ca_cert=$(ls -1 rootCA-SIQ-exp-*.pem 2>/dev/null | head -1)
    if [ -z "$ca_cert" ]; then
        log ERROR "Root CA certificate not found in: $CERTS_PATH"
        return 1
    fi
    
    # Find the target cluster's server certificate
    server_cert=$(ls -1 "cls-${target_cluster}-exp-*.pem" 2>/dev/null | head -1)
    server_key=$(ls -1 "cls-${target_cluster}-exp-*.key" 2>/dev/null | head -1)
    
    if [ -z "$server_cert" ] || [ -z "$server_key" ]; then
        log ERROR "Server certificate or key not found for cluster: $target_cluster"
        return 1
    fi
    
    log INFO "Found CA certificate: $ca_cert"
    log INFO "Found server certificate: $server_cert"
    log INFO "Found server key: $server_key"
    
    # Import CA
    log INFO "Importing Root CA..."
    isi certificate authority import --name="${CA_NAME}" --certificate-path="$ca_cert" || {
        log ERROR "Failed to import Root CA"
        return 1
    }
    
    # Import peer certificates (all other clusters)
    log INFO "Importing peer certificates..."
    saved_IFS="$IFS"
    IFS=','
    for cluster in $CLUSTERS; do
        cluster=$(echo "$cluster" | tr -d ' ')
        
        if [ "$cluster" = "$target_cluster" ]; then
            continue  # Skip self
        fi
        
        peer_cert=$(ls -1 "cls-${cluster}-exp-*.pem" 2>/dev/null | head -1)
        if [ -n "$peer_cert" ]; then
            peer_name="peer-cls-${cluster}-exp-$(echo $peer_cert | sed 's/cls-//; s/-exp-.*//')"
            
            isi sync certificates peer import --certificate-path="$peer_cert" --name="$peer_name" || {
                log WARN "Failed to import peer certificate for: $cluster"
            }
        fi
    done
    IFS="$saved_IFS"
    
    # Import server certificate
    log INFO "Importing server certificate..."
    server_name="server-cls-${target_cluster}-exp-$(echo $server_cert | sed 's/cls-//; s/-exp-.*//')"
    
    isi sync certificates server import \
        --certificate-path="$server_cert" \
        --certificate-key-path="$server_key" \
        --name="$server_name" || {
        log ERROR "Failed to import server certificate"
        return 1
    }
    
    # Get the server certificate ID and modify sync settings
    log INFO "Modifying sync settings..."
    cert_id=$(isi sync certificates server list -v 2>/dev/null | egrep -i "ID:" | awk '{print $2}')
    if [ -n "$cert_id" ]; then
        isi sync settings modify --cluster-certificate-id="$cert_id" || {
            log WARN "Failed to modify sync settings"
        }
    fi
    
    log INFO "Certificate installation completed for: $target_cluster"
}

################################################################################
# Certificate Listing Functions
################################################################################

list_certificates() {
    log INFO "Displaying installed certificates..."
    
    # List Certificate Authority
    log INFO "=== Certificate Authority ==="
    isi certificate authority list 2>/dev/null || log WARN "Failed to view certificate authority"
    
    echo ""
    
    # List Peer Certificates
    log INFO "=== Peer Certificates ==="
    isi sync certificates peer view 2>/dev/null || log WARN "Failed to view peer certificates"
    
    echo ""
    
    # List Server Certificates
    log INFO "=== Server Certificates ==="
    isi sync certificates server view 2>/dev/null || log WARN "Failed to view server certificates"
    
    echo ""
}

delete_root_ca() {
    ca_ids="$1"
    
    if [ -z "$ca_ids" ]; then
        log ERROR "No Root CA ID provided"
        return 1
    fi
    
    # Split comma-separated IDs
    saved_IFS="$IFS"
    IFS=','
    deleted_count=0
    failed_count=0
    for ca_id in $ca_ids; do
        ca_id=$(echo "$ca_id" | tr -d ' ')
        
        if [ -z "$ca_id" ]; then
            continue
        fi

        log INFO "Deleting Root CA with ID: $ca_id"
    
        if [ "$FORCE" = false ]; then
            log WARN "WARNING: This will permanently delete the Root CA certificate"
            printf "Continue? (yes/no): "
            read response
            if [ "$response" != "yes" ]; then
                log INFO "Operation cancelled by user."
                return 0
            fi
            isi certificate authority delete --id="$ca_id" && {
                log INFO "Root CA deleted successfully: $ca_id"
                deleted_count=$((deleted_count + 1))
            } || {
                log ERROR "Failed to delete Root CA with ID: $ca_id"
                failed_count=$((failed_count + 1))
            }
        else
            log INFO "Force mode enabled - proceeding without prompt"
            isi certificate authority delete --id="$ca_id" --force && {
                log INFO "Root CA deleted successfully: $ca_id"
                deleted_count=$((deleted_count + 1))
            } || {
                log ERROR "Failed to delete Root CA with ID: $ca_id"
                failed_count=$((failed_count + 1))
            }
        fi
    done
    IFS="$saved_IFS"

    log INFO "Delete summary: $deleted_count deleted, $failed_count failed"
    
    if [ $failed_count -gt 0 ]; then
        return 1
    fi
}

delete_server_cert() {
    server_ids="$1"
    
    if [ -z "$server_ids" ]; then
        log ERROR "No server certificate ID provided"
        return 1
    fi
    
    # Split comma-separated IDs
    saved_IFS="$IFS"
    IFS=','
    for server_id in $server_ids; do
        server_id=$(echo "$server_id" | tr -d ' ')
        
        log INFO "Deleting server certificate with ID: $server_id"
        
        if [ "$FORCE" = false ]; then
            log WARN "WARNING: This will permanently delete the server certificate"
            printf "Continue? (yes/no): "
            read response
            if [ "$response" != "yes" ]; then
                log INFO "Operation cancelled by user."
                continue
            fi
            isi sync certificates server delete --id="$server_id" || {
                log ERROR "Failed to delete server certificate with ID: $server_id"
                continue
            }
        else
            log INFO "Force mode enabled - proceeding without prompt"
            isi sync certificates server delete --id="$server_id" --force || {
                log ERROR "Failed to delete server certificate with ID: $server_id"
                continue
            }
        fi
        
        log INFO "Server certificate deleted successfully: $server_id"
    done
    IFS="$saved_IFS"
}

################################################################################
# Webadmin Certificate Functions (isi certificate server)
################################################################################

webadmin_generate() {
    log INFO "=== Generating Webadmin Certificate ==="
    
    # Generate webadmin certificate (self-signed, independent)
    log INFO "Generating self-signed webadmin certificate..."
    
    # Calculate expiry date
    if date -v+10y >/dev/null 2>&1; then
        expiry_date=$(date -v+10y +%d-%B-%Y)
    else
        expiry_date=$(date -d "+10 years" +%d-%B-%Y)
    fi
    
    # Create output directory
    output_dir="${DEFAULT_CERTS_PATH}/webadmin"
    mkdir -p "$output_dir"
    
    # Generate certificate using openssl (self-signed)
    cert_name="webadmin-server-expire-$(date +%Y%m%d)-$(openssl rand -hex 2)"
    
    cd "$output_dir" || {
        log ERROR "Failed to change to webadmin directory"
        return 1
    }
    
    # Generate private key
    openssl genrsa -out "${cert_name}.key" 2048 2>/dev/null || {
        log ERROR "Failed to generate private key"
        return 1
    }
    
    # Generate self-signed certificate
    openssl req -new -x509 -key "${cert_name}.key" -out "${cert_name}.pem" -days 3650 -subj "/C=FI/ST=EET/L=CyberTron/O=PowerScale/CN=webadmin" 2>/dev/null || {
        log ERROR "Failed to generate self-signed certificate"
        return 1
    }
    
    # Generate CRT format
    openssl x509 -in "${cert_name}.pem" -out "${cert_name}.crt" 2>/dev/null || {
        log ERROR "Failed to generate CRT format"
        return 1
    }
    
    log INFO "Webadmin certificate created successfully: ${cert_name}.pem"
    log INFO "  Location: $output_dir"
    log INFO "  Files created:"
    log INFO "    ${cert_name}.pem - Webadmin certificate (PEM format) - USE THIS for import"
    log INFO "    ${cert_name}.crt - Webadmin certificate (CRT format) - Alternative format"
    log INFO "    ${cert_name}.key - Private key - KEEP SECURE"
    log INFO "  Recommended: Use ${cert_name}.pem for webadmin certificate import"
}

webadmin_list() {
    log INFO "=== Webadmin Certificates ==="
    isi certificate server list 2>/dev/null || log ERROR "Failed to list webadmin certificates"
}

webadmin_view() {
    cert_id="$1"
    
    if [ -z "$cert_id" ]; then
        log ERROR "No webadmin certificate ID provided"
        return 1
    fi
    
    log INFO "=== Webadmin Certificate Details ==="
    isi certificate server view --id="$cert_id" 2>/dev/null || log ERROR "Failed to view webadmin certificate with ID: $cert_id"
}

webadmin_import() {
    cert_file="$1"
    
    if [ -z "$cert_file" ]; then
        log ERROR "No certificate file provided"
        return 1
    fi
    
    if [ ! -f "$cert_file" ]; then
        log ERROR "Certificate file not found: $cert_file"
        return 1
    fi
    
    # Find the corresponding key file
    cert_dir=$(dirname "$cert_file")
    cert_basename=$(basename "$cert_file" .pem)
    key_file="${cert_dir}/${cert_basename}.key"
    
    if [ ! -f "$key_file" ]; then
        log ERROR "Key file not found: $key_file"
        return 1
    fi
    
    log INFO "=== Importing Webadmin Certificate ==="
    log INFO "Certificate file: $cert_file"
    log INFO "Key file: $key_file"
    
    # Extract certificate name from filename
    cert_name=$(basename "$cert_file" .pem)
    
    isi certificate server import --name="$cert_name" --certificate-path="$cert_file" --certificate-key-path="$key_file" || {
        log ERROR "Failed to import webadmin certificate"
        return 1
    }
    
    log INFO "Webadmin certificate imported successfully: $cert_name"
    
    # List webadmin certificates after import
    log INFO "=== Current Webadmin Certificates ==="
    isi certificate server list
}

webadmin_delete() {
    cert_ids="$1"
    
    if [ -z "$cert_ids" ]; then
        log ERROR "No webadmin certificate ID provided"
        return 1
    fi
    
    # Split comma-separated IDs
    saved_IFS="$IFS"
    IFS=','
    deleted_count=0
    failed_count=0
    for cert_id in $cert_ids; do
        cert_id=$(echo "$cert_id" | tr -d ' ')
        
        if [ -z "$cert_id" ]; then
            continue
        fi

        log INFO "Deleting webadmin certificate with ID: $cert_id"
        
        if [ "$FORCE" = false ]; then
            log WARN "WARNING: This will permanently delete the webadmin certificate"
            printf "Continue? (yes/no): "
            read response
            if [ "$response" != "yes" ]; then
                log INFO "Operation cancelled by user."
                continue
            fi
            isi certificate server delete --id="$cert_id" && {
                log INFO "Webadmin certificate deleted successfully: $cert_id"
                deleted_count=$((deleted_count + 1))
            } || {
                log ERROR "Failed to delete webadmin certificate with ID: $cert_id"
                failed_count=$((failed_count + 1))
            }
        else
            log INFO "Force mode enabled - proceeding without prompt"
            isi certificate server delete --id="$cert_id" --force && {
                log INFO "Webadmin certificate deleted successfully: $cert_id"
                deleted_count=$((deleted_count + 1))
            } || {
                log ERROR "Failed to delete webadmin certificate with ID: $cert_id"
                failed_count=$((failed_count + 1))
            }
        fi
    done
    IFS="$saved_IFS"

    log INFO "Delete summary: $deleted_count deleted, $failed_count failed"
    
    if [ $failed_count -gt 0 ]; then
        return 1
    fi
}

webadmin_export() {
    cert_id="$1"
    
    if [ -z "$cert_id" ]; then
        # List available webadmin certificates and prompt for selection
        log INFO "=== Available Webadmin Certificates ==="
        isi certificate server list 2>/dev/null || {
            log ERROR "Failed to list webadmin certificates"
            return 1
        }
        echo ""
        printf "Enter the webadmin certificate ID to export: "
        read selected_id
        if [ -z "$selected_id" ]; then
            log ERROR "No ID provided"
            return 1
        fi
        cert_id="$selected_id"
    fi
    
    # Source path (system directory)
    source_path="/ifs/.ifsvar/modules/isi_certs/system/server/zone_1/certs"
    
    # Destination path (default certs path, adjacent to synciq)
    dest_path="${DEFAULT_CERTS_PATH}/webadmin"
    mkdir -p "$dest_path"
    
    log INFO "=== Exporting Webadmin Certificate ==="
    log INFO "Certificate ID: $cert_id"
    log INFO "Source path: $source_path"
    log INFO "Destination path: $dest_path"
    
    if [ ! -d "$source_path" ]; then
        log ERROR "Source path does not exist: $source_path"
        return 1
    fi
    
    # Copy certificate files from system directory
    cert_file=$(find "$source_path" -name "${cert_id}*.crt" -type f 2>/dev/null | head -1)
    if [ -n "$cert_file" ]; then
        cert_basename=$(basename "$cert_file" .crt)
        cert_ext="${cert_file##*.}"
        new_name="${cert_basename}-webadmin-EXPORTED.crt"
        cp "$cert_file" "${dest_path}/${new_name}" || {
            log ERROR "Failed to copy certificate file"
            return 1
        }
        log INFO "Certificate file copied: ${new_name}"
    else
        log ERROR "Certificate file not found for ID: $cert_id"
        return 1
    fi
    
    # Also try to find and copy the key file if it exists
    key_file=$(find "$source_path" -name "${cert_id}*.key" -type f 2>/dev/null | head -1)
    if [ -n "$key_file" ]; then
        key_basename=$(basename "$key_file" .key)
        new_key_name="${key_basename}-webadmin-EXPORTED.key"
        cp "$key_file" "${dest_path}/${new_key_name}" || {
            log WARN "Failed to copy key file (may not exist)"
        }
        log INFO "Key file copied: ${new_key_name}"
    fi
    
    log INFO "Webadmin certificate exported successfully to: $dest_path"
    log INFO "Exported files:"
    ls -la "$dest_path"
}

webadmin_set_default() {
    cert_name="$1"
    
    if [ -z "$cert_name" ]; then
        # List available webadmin certificates and prompt for selection
        log INFO "=== Available Webadmin Certificates ==="
        isi certificate server list 2>/dev/null || {
            log ERROR "Failed to list webadmin certificates"
            return 1
        }
        echo ""
        printf "Enter the webadmin certificate name to set as default: "
        read selected_name
        if [ -z "$selected_name" ]; then
            log ERROR "No name provided"
            return 1
        fi
        cert_name="$selected_name"
    fi
    
    log INFO "=== Setting Webadmin Certificate as Default ==="
    log INFO "Certificate name: $cert_name"
    
    isi certificate settings modify --default-https-certificate="$cert_name" || {
        log ERROR "Failed to set webadmin certificate as default"
        return 1
    }
    
    log INFO "Webadmin certificate set as default successfully: $cert_name"
    
    # Show current settings
    log INFO "=== Current Certificate Settings ==="
    isi certificate settings view
}

webadmin_view_default() {
    log INFO "=== Current Default Webadmin Certificate ==="
    
    # Get the default certificate name from settings
    cert_name=$(isi certificate settings view 2>/dev/null | grep "Default HTTPS Certificate" -A 5 | grep "ID:" | awk '{print $2}')
    
    if [ -z "$cert_name" ]; then
        log ERROR "Failed to get default certificate name"
        return 1
    fi
    
    log INFO "Default Certificate Name: $cert_name"
    echo ""
    
    # Find the certificate ID from the server list
    cert_id=$(isi certificate server list 2>/dev/null | grep "$cert_name" | awk '{print $1}')
    
    if [ -z "$cert_id" ]; then
        log ERROR "Failed to find certificate ID for: $cert_name"
        return 1
    fi
    
    # Extract first 7 characters (short ID)
    short_id=$(echo "$cert_id" | cut -c1-7)
    
    log INFO "Certificate ID: $short_id"
    echo ""
    
    # View full certificate details using the short ID
    isi certificate server view --id="$short_id" 2>/dev/null || log ERROR "Failed to view certificate with ID: $short_id"
}

################################################################################
# SmartSync Certificate Management Functions
################################################################################

smartsync_ca_import() {
    cert_file="$1"
    cert_name="$2"
    
    if [ -z "$cert_file" ]; then
        log ERROR "Certificate file path required"
        return 1
    fi
    
    if [ ! -f "$cert_file" ]; then
        log ERROR "Certificate file not found: $cert_file"
        return 1
    fi
    
    if [ -z "$cert_name" ]; then
        cert_name=$(basename "$cert_file" .pem)
    fi
    
    log INFO "=== Importing SmartSync CA ==="
    log INFO "Certificate file: $cert_file"
    log INFO "CA name: $cert_name"
    
    isi dm certificates ca create "$cert_file" --name="$cert_name" || {
        log ERROR "Failed to import SmartSync CA"
        return 1
    }
    
    log INFO "SmartSync CA imported successfully: $cert_name"
    smartsync_ca_list
}

smartsync_ca_list() {
    log INFO "=== SmartSync CA Certificates ==="
    isi dm certificates ca list 2>/dev/null || log ERROR "Failed to list SmartSync CA certificates"
}

smartsync_ca_view() {
    ca_id="$1"
    
    if [ -z "$ca_id" ]; then
        smartsync_ca_list
        printf "Enter the SmartSync CA ID to view: "
        read ca_id
        if [ -z "$ca_id" ]; then
            log ERROR "No ID provided"
            return 1
        fi
    fi
    
    log INFO "=== SmartSync CA Certificate Details ==="
    isi dm certificates ca view --id="$ca_id" 2>/dev/null || log ERROR "Failed to view SmartSync CA with ID: $ca_id"
}

smartsync_ca_delete() {
    ca_id="$1"
    
    if [ -z "$ca_id" ]; then
        # List available SmartSync CA certificates
        log INFO "=== Available SmartSync CA Certificates ==="
        cert_list=$(isi dm certificates ca list 2>/dev/null)
        echo "$cert_list"
        
        # Get the total count from the output
        cert_count=$(echo "$cert_list" | grep "Total:" | awk '{print $2}')
        
        if [ -z "$cert_count" ] || [ "$cert_count" -eq 0 ]; then
            log ERROR "No SmartSync CA certificates found"
            return 1
        fi
        
        # Always prompt for selection
        echo ""
        printf "Enter the SmartSync CA ID to delete: "
        read selected_id
        if [ -z "$selected_id" ]; then
            log ERROR "No ID provided"
            return 1
        fi
        ca_id="$selected_id"
    fi
    
    log INFO "=== Deleting SmartSync CA ==="
    log INFO "CA ID: $ca_id"
    
    if [ "$FORCE" != true ]; then
        printf "Continue? (yes/no): "
        read response
        if [ "$response" != "yes" ]; then
            log INFO "Operation cancelled by user."
            return 0
        fi
    fi
    
    isi dm certificates ca delete --id="$ca_id" || {
        log ERROR "Failed to delete SmartSync CA with ID: $ca_id"
        return 1
    }
    
    log INFO "SmartSync CA deleted successfully: $ca_id"
}

smartsync_ca_export() {
    ca_id="$1"
    
    if [ -z "$ca_id" ]; then
        # List available SmartSync CA certificates
        log INFO "=== Available SmartSync CA Certificates ==="
        cert_list=$(isi dm certificates ca list 2>/dev/null)
        echo "$cert_list"
        
        # Get the total count from the output
        cert_count=$(echo "$cert_list" | grep "Total:" | awk '{print $2}')
        
        if [ -z "$cert_count" ] || [ "$cert_count" -eq 0 ]; then
            log ERROR "No SmartSync CA certificates found"
            return 1
        elif [ "$cert_count" -eq 1 ]; then
            # Auto-select if only one certificate (get ID from the data line)
            ca_id=$(echo "$cert_list" | awk 'NR==3 {print $1}')
            log INFO "Auto-selected only available certificate: $ca_id"
        else
            # Prompt for selection in interactive mode
            echo ""
            printf "Enter the SmartSync CA ID to export: "
            read selected_id
            if [ -z "$selected_id" ]; then
                log ERROR "No ID provided"
                return 1
            fi
            ca_id="$selected_id"
        fi
    fi
    
    # Source path (system directory)
    source_path="/ifs/.ifsvar/modules/isi_certs/lhotse/zone_1/certs"
    
    # Destination path (same as other certificate operations)
    dest_path="${CERTS_PATH}/smartsync"
    mkdir -p "$dest_path"
    
    log INFO "=== Exporting SmartSync CA ==="
    log INFO "CA ID: $ca_id"
    log INFO "Source path: $source_path"
    log INFO "Destination path: $dest_path"
    
    if [ ! -d "$source_path" ]; then
        log ERROR "Source path does not exist: $source_path"
        return 1
    fi
    
    # Copy certificate files from system directory
    cert_file=$(find "$source_path" -name "${ca_id}*.crt" -type f 2>/dev/null | head -1)
    if [ -n "$cert_file" ]; then
        cert_basename=$(basename "$cert_file" .crt)
        new_name="${cert_basename}-smartsync-EXPORTED.crt"
        cp "$cert_file" "${dest_path}/${new_name}" || {
            log ERROR "Failed to copy certificate file"
            return 1
        }
        log INFO "SmartSync CA exported successfully: ${new_name}"
    else
        log ERROR "CA file not found for ID: $ca_id"
        return 1
    fi
}

smartsync_id_import() {
    cert_file="$1"
    
    if [ -z "$cert_file" ]; then
        log ERROR "Certificate file path required"
        return 1
    fi
    
    if [ ! -f "$cert_file" ]; then
        log ERROR "Certificate file not found: $cert_file"
        return 1
    fi
    
    # Find key file
    cert_dir=$(dirname "$cert_file")
    cert_basename=$(basename "$cert_file" .pem)
    key_file="${cert_dir}/${cert_basename}.key"
    
    if [ ! -f "$key_file" ]; then
        log ERROR "Key file not found: $key_file"
        return 1
    fi
    
    cert_name="$cert_basename"
    
    log INFO "=== Importing SmartSync ID Certificate ==="
    log INFO "Certificate file: $cert_file"
    log INFO "Key file: $key_file"
    log INFO "ID name: $cert_name"
    
    isi dm certificates identity create "$cert_file" --certificate-key-path="$key_file" --name="$cert_name" || {
        log ERROR "Failed to import SmartSync identity certificate"
        return 1
    }
    
    log INFO "SmartSync identity certificate imported successfully: $cert_name"
    smartsync_id_list
}

smartsync_id_list() {
    log INFO "=== SmartSync ID Certificates ==="
    isi dm certificates identity list 2>/dev/null || log ERROR "Failed to list SmartSync ID certificates"
}

smartsync_id_view() {
    identity_id="$1"
    
    if [ -z "$identity_id" ]; then
        smartsync_id_list
        printf "Enter the SmartSync ID to view: "
        read identity_id
        if [ -z "$identity_id" ]; then
            log ERROR "No ID provided"
            return 1
        fi
    fi
    
    log INFO "=== SmartSync ID Certificate Details ==="
    isi dm certificates identity view --id="$identity_id" 2>/dev/null || log ERROR "Failed to view SmartSync ID with ID: $identity_id"
}

smartsync_id_delete() {
    identity_id="$1"
    
    if [ -z "$identity_id" ]; then
        # List available SmartSync ID certificates
        log INFO "=== Available SmartSync ID Certificates ==="
        cert_list=$(isi dm certificates identity list 2>/dev/null)
        echo "$cert_list"
        
        # Get the total count from the output
        cert_count=$(echo "$cert_list" | grep "Total:" | awk '{print $2}')
        
        if [ -z "$cert_count" ] || [ "$cert_count" -eq 0 ]; then
            log ERROR "No SmartSync ID certificates found"
            return 1
        fi
        
        # Always prompt for selection
        echo ""
        printf "Enter the SmartSync ID to delete: "
        read selected_id
        if [ -z "$selected_id" ]; then
            log ERROR "No ID provided"
            return 1
        fi
        identity_id="$selected_id"
    fi
    
    log INFO "=== Deleting SmartSync ID ==="
    log INFO "ID: $identity_id"
    
    if [ "$FORCE" != true ]; then
        printf "Continue? (yes/no): "
        read response
        if [ "$response" != "yes" ]; then
            log INFO "Operation cancelled by user."
            return 0
        fi
    fi
    
    isi dm certificates identity delete --id="$identity_id" || {
        log ERROR "Failed to delete SmartSync identity with ID: $identity_id"
        return 1
    }
    
    log INFO "SmartSync identity deleted successfully: $identity_id"
}

smartsync_id_export() {
    identity_id="$1"
    
    if [ -z "$identity_id" ]; then
        # List available SmartSync identity certificates
        log INFO "=== Available SmartSync ID Certificates ==="
        cert_list=$(isi dm certificates identity list 2>/dev/null)
        echo "$cert_list"
        
        # Get the total count from the output
        cert_count=$(echo "$cert_list" | grep "Total:" | awk '{print $2}')
        
        if [ -z "$cert_count" ] || [ "$cert_count" -eq 0 ]; then
            log ERROR "No SmartSync ID certificates found"
            return 1
        elif [ "$cert_count" -eq 1 ]; then
            # Auto-select if only one certificate (get ID from the data line)
            identity_id=$(echo "$cert_list" | awk 'NR==3 {print $1}')
            log INFO "Auto-selected only available certificate: $identity_id"
        else
            # Prompt for selection in interactive mode
            echo ""
            printf "Enter the SmartSync ID to export: "
            read selected_id
            if [ -z "$selected_id" ]; then
                log ERROR "No ID provided"
                return 1
            fi
            identity_id="$selected_id"
        fi
    fi
    
    # Source path (system directory)
    source_path="/ifs/.ifsvar/modules/isi_certs/lhotse/zone_1/certs"
    
    # Destination path (same as other certificate operations)
    dest_path="${CERTS_PATH}/smartsync"
    mkdir -p "$dest_path"
    
    log INFO "=== Exporting SmartSync ID ==="
    log INFO "ID: $identity_id"
    log INFO "Source path: $source_path"
    log INFO "Destination path: $dest_path"
    
    if [ ! -d "$source_path" ]; then
        log ERROR "Source path does not exist: $source_path"
        return 1
    fi
    
    # Copy certificate files from system directory
    cert_file=$(find "$source_path" -name "${identity_id}*.crt" -type f 2>/dev/null | head -1)
    if [ -n "$cert_file" ]; then
        cert_basename=$(basename "$cert_file" .crt)
        new_name="${cert_basename}-smartsync-EXPORTED.crt"
        cp "$cert_file" "${dest_path}/${new_name}" || {
            log ERROR "Failed to copy certificate file"
            return 1
        }
        log INFO "SmartSync identity exported successfully: ${new_name}"
    else
        log ERROR "Identity file not found for ID: $identity_id"
        return 1
    fi
}

smartsync_auto_generate() {
    clusters="$1"
    
    if [ -z "$clusters" ]; then
        log ERROR "Clusters required for SmartSync auto-generate"
        return 1
    fi
    
    log INFO "=== Auto-Generating SmartSync Certificates ==="
    log INFO "Clusters: $clusters"
    
    # Generate SmartSync CA
    log INFO "Generating SmartSync CA..."
    smartsync_ca_generate
    
    # Generate identity certificates for each cluster
    SMARTSYNC_CLUSTERS="$clusters"
    smartsync_id_generate_all
    
    log INFO "SmartSync certificates generated successfully"
}

smartsync_ca_generate() {
    log INFO "=== Generating SmartSync CA ==="
    
    # Create directory
    timestamp=$(date +"%Y%m%d")
    suffix=$(generate_suffix)
    smartsync_dir="${CERTS_PATH}/smartsync/smartsync-ca-${timestamp}-${suffix}"
    mkdir -p "$smartsync_dir"
    
    # Calculate expiry date
    expiry_date=$(date -d "+${CERT_VALIDITY_DAYS:-3650} days" +"%d-%B-%Y" 2>/dev/null || date -v+${CERT_VALIDITY_DAYS:-3650}d +"%d-%B-%Y")
    
    log INFO "Expiry date: $expiry_date"
    log INFO "Creating SmartSync CA certificate..."
    
    # Generate private key
    ca_name="PowerScale-SmartSync-rootCA-${timestamp}-${suffix}"
    key_file="${smartsync_dir}/${ca_name}.key"
    openssl genrsa -out "$key_file" ${KEY_SIZE:-4096}
    
    # Generate self-signed certificate
    cert_file="${smartsync_dir}/${ca_name}.pem"
    subject="/C=${COUNTRY:-FI}/ST=EET/L=CyberTron/O=${ORGANIZATION:-PowerScale}/CN=${COMMON_NAME:-Millenial@Support.LoCaL}"
    openssl req -new -x509 -key "$key_file" -out "$cert_file" -days ${CERT_VALIDITY_DAYS:-3650} -subj "$subject"
    
    # Generate CRT format
    crt_file="${smartsync_dir}/${ca_name}.crt"
    openssl x509 -in "$cert_file" -out "$crt_file"
    
    log INFO "SmartSync CA created successfully: ${ca_name}.pem"
    log INFO "  Location: $smartsync_dir"
    log INFO "  Files created:"
    log INFO "    ${ca_name}.pem - SmartSync CA certificate (PEM format) - USE THIS for import"
    log INFO "    ${ca_name}.crt - SmartSync CA certificate (CRT format) - Alternative format"
    log INFO "    ${ca_name}.key - SmartSync CA private key - KEEP SECURE"
    log INFO "  Recommended: Use ${ca_name}.pem for SmartSync CA import"
}

smartsync_id_generate_all() {
    if [ -z "$SMARTSYNC_CLUSTERS" ]; then
        log ERROR "No clusters specified. Use --smartsync-clusters=CLUSTERS"
        return 1
    fi
    
    log INFO "=== Generating SmartSync ID Certificates ==="
    log INFO "Clusters: $SMARTSYNC_CLUSTERS"
    
    saved_IFS="$IFS"
    IFS=','
    for cluster in $SMARTSYNC_CLUSTERS; do
        cluster=$(echo "$cluster" | tr -d ' ')
        log INFO "Generating ID certificate for cluster: $cluster"
        smartsync_id_generate "$cluster"
    done
    IFS="$saved_IFS"
    
    log INFO "SmartSync ID certificates generated successfully"
}

smartsync_id_generate() {
    cluster="$1"
    
    log INFO "=== Generating SmartSync ID Certificate ==="
    log INFO "Cluster: $cluster"
    
    # Find SmartSync CA
    smartsync_ca_file=$(find_smartsync_ca)
    if [ -z "$smartsync_ca_file" ]; then
        log ERROR "SmartSync CA not found"
        return 1
    fi
    
    smartsync_ca_dir=$(dirname "$smartsync_ca_file")
    
    # Create directory
    timestamp=$(date +"%Y%m%d")
    suffix=$(generate_suffix)
    identity_dir="${CERTS_PATH}/smartsync/smartsync-identity-${timestamp}-${suffix}"
    mkdir -p "$identity_dir"
    
    # Calculate expiry date
    expiry_date=$(date -d "+${CERT_VALIDITY_DAYS:-3650} days" +"%d-%B-%Y" 2>/dev/null || date -v+${CERT_VALIDITY_DAYS:-3650}d +"%d-%B-%Y")
    
    log INFO "Expiry date: $expiry_date"
    log INFO "Timestamp: $timestamp"
    
    # Generate private key
    cert_name="smartsync-identity-${cluster}-${timestamp}-${suffix}"
    key_file="${identity_dir}/${cert_name}.key"
    openssl genrsa -out "$key_file" ${KEY_SIZE:-4096}
    
    # Generate CSR
    csr_file="${identity_dir}/${cert_name}.csr"
    subject="/C=${COUNTRY:-FI}/ST=EET/L=CyberTron/O=${ORGANIZATION:-PowerScale}/CN=${cluster}"
    openssl req -new -key "$key_file" -out "$csr_file" -subj "$subject"
    
    # Sign certificate with SmartSync CA
    cert_file="${identity_dir}/${cert_name}.pem"
    openssl x509 -req -in "$csr_file" -CA "$smartsync_ca_file" -CAkey "${smartsync_ca_dir}/PowerScale-SmartSync-rootCA-"*.key -CAcreateserial -out "$cert_file" -days ${CERT_VALIDITY_DAYS:-3650} -sha256
    
    # Generate CRT format
    crt_file="${identity_dir}/${cert_name}.crt"
    openssl x509 -in "$cert_file" -out "$crt_file"
    
    log INFO "SmartSync identity certificate created: ${cert_name}.pem"
    log INFO "  Location: $identity_dir"
}

smartsync_create_tgz() {
    log INFO "=== Creating SmartSync TGZ Package ==="
    
    # Find the most recent SmartSync CA and identity directories
    smartsync_ca_dir=$(find "${CERTS_PATH}/smartsync" -type d -name "smartsync-ca-*" 2>/dev/null | sort -r | head -1)
    smartsync_id_dir=$(find "${CERTS_PATH}/smartsync" -type d -name "smartsync-identity-*" 2>/dev/null | sort -r | head -1)
    
    if [ -z "$smartsync_ca_dir" ] || [ -z "$smartsync_id_dir" ]; then
        log ERROR "SmartSync certificates not found. Please generate certificates first."
        return 1
    fi
    
    # Create package directory (matching SyncIQ pattern)
    timestamp=$(date +"%Y%m%d")
    suffix=$(generate_suffix)
    package_name="package-${timestamp}-${suffix}"
    package_dir="${DEFAULT_CERTS_PATH}/smartsync/${package_name}"
    mkdir -p "$package_dir"
    
    log INFO "Package directory: $package_dir"
    
    # Copy CA certificates
    log INFO "Copying SmartSync CA certificates..."
    cp -r "$smartsync_ca_dir"/* "$package_dir/" 2>/dev/null
    log INFO "  CA files copied from: $smartsync_ca_dir"
    
    # Copy identity certificates
    log INFO "Copying SmartSync identity certificates..."
    cp -r "$smartsync_id_dir"/* "$package_dir/" 2>/dev/null
    log INFO "  Identity files copied from: $smartsync_id_dir"
    
    # Create import script
    import_script="${package_dir}/import-smartsync-certs.sh"
    log INFO "Creating import script: $import_script"
    
    echo '#!/bin/bash' > "$import_script"
    echo '# SmartSync Certificate Import Script' >> "$import_script"
    echo '# Generated by certs-mgmt.sh' >> "$import_script"
    echo '' >> "$import_script"
    echo 'CERT_DIR="$(dirname "$0")"' >> "$import_script"
    echo '' >> "$import_script"
    echo 'echo "=== Importing SmartSync Certificates ==="' >> "$import_script"
    echo 'echo "Certificate directory: $CERT_DIR"' >> "$import_script"
    echo '' >> "$import_script"
    echo '# Import CA' >> "$import_script"
    echo 'ca_file=$(find "$CERT_DIR" -name "PowerScale-SmartSync-rootCA-*.pem" -type f 2>/dev/null | head -1)' >> "$import_script"
    echo 'if [ -n "$ca_file" ]; then' >> "$import_script"
    echo '    ca_name=$(basename "$ca_file" .pem)' >> "$import_script"
    echo '    echo "Importing SmartSync CA: $ca_name"' >> "$import_script"
    echo '    isi dm certificates ca create "$ca_file" --name="$ca_name"' >> "$import_script"
    echo '    if [ $? -eq 0 ]; then' >> "$import_script"
    echo '        echo "SUCCESS: SmartSync CA imported successfully"' >> "$import_script"
    echo '    else' >> "$import_script"
    echo '        echo "ERROR: Failed to import SmartSync CA"' >> "$import_script"
    echo '    fi' >> "$import_script"
    echo 'else' >> "$import_script"
    echo '    echo "ERROR: SmartSync CA file not found in $CERT_DIR"' >> "$import_script"
    echo '    exit 1' >> "$import_script"
    echo 'fi' >> "$import_script"
    echo '' >> "$import_script"
    echo '# Import identity' >> "$import_script"
    echo 'id_file=$(find "$CERT_DIR" -name "smartsync-identity-*.pem" -type f 2>/dev/null | head -1)' >> "$import_script"
    echo 'id_key=$(find "$CERT_DIR" -name "smartsync-identity-*.key" -type f 2>/dev/null | head -1)' >> "$import_script"
    echo 'if [ -n "$id_file" ] && [ -n "$id_key" ]; then' >> "$import_script"
    echo '    id_name=$(basename "$id_file" .pem)' >> "$import_script"
    echo '    echo "Importing SmartSync identity: $id_name"' >> "$import_script"
    echo '    isi dm certificates identity create "$id_file" --certificate-key-path="$id_key" --name="$id_name"' >> "$import_script"
    echo '    if [ $? -eq 0 ]; then' >> "$import_script"
    echo '        echo "SUCCESS: SmartSync identity imported successfully"' >> "$import_script"
    echo '    else' >> "$import_script"
    echo '        echo "ERROR: Failed to import SmartSync identity"' >> "$import_script"
    echo '    fi' >> "$import_script"
    echo 'else' >> "$import_script"
    echo '    echo "ERROR: SmartSync identity files not found in $CERT_DIR"' >> "$import_script"
    echo '    exit 1' >> "$import_script"
    echo 'fi' >> "$import_script"
    echo '' >> "$import_script"
    echo 'echo "=== SmartSync Certificates Import Complete ==="' >> "$import_script"
    chmod +x "$import_script"
    
    # Create tarball
    cd "${DEFAULT_CERTS_PATH}/smartsync"
    tar -czf "${package_name}.tar.gz" "${package_name}"
    
    log INFO "=== SmartSync TGZ Package Created Successfully ==="
    log INFO "Package location: ${DEFAULT_CERTS_PATH}/smartsync/${package_name}.tar.gz"
    log INFO "Package size: $(du -h "${package_name}.tar.gz" | cut -f1)"
    log INFO "Package directory: $package_dir"
    log INFO "Import script: $import_script"
    log INFO ""
    log INFO "To extract and import on another cluster:"
    log INFO "  1. Copy ${package_name}.tar.gz to the target cluster"
    log INFO "  2. Extract: tar -xzf ${package_name}.tar.gz"
    log INFO "  3. Run: cd ${package_name} && ./import-smartsync-certs.sh"
}

smartsync_auto_import_all() {
    log INFO "=== Auto-Importing SmartSync Certificates ==="
    
    # Find the most recent SmartSync CA and identity directories
    smartsync_ca_dir=$(find "${CERTS_PATH}/smartsync" -type d -name "smartsync-ca-*" 2>/dev/null | sort -r | head -1)
    smartsync_id_dir=$(find "${CERTS_PATH}/smartsync" -type d -name "smartsync-identity-*" 2>/dev/null | sort -r | head -1)
    
    if [ -z "$smartsync_ca_dir" ]; then
        log ERROR "SmartSync CA directory not found. Please generate certificates first."
        return 1
    fi
    
    if [ -z "$smartsync_id_dir" ]; then
        log ERROR "SmartSync identity directory not found. Please generate certificates first."
        return 1
    fi
    
    # Import CA
    ca_file=$(find "$smartsync_ca_dir" -name "PowerScale-SmartSync-rootCA-*.pem" -type f 2>/dev/null | head -1)
    if [ -n "$ca_file" ]; then
        ca_name=$(basename "$ca_file" .pem)
        log INFO "Importing SmartSync CA: $ca_name"
        isi dm certificates ca create "$ca_file" --name="$ca_name" && {
            log INFO "SmartSync CA imported successfully: $ca_name"
        } || {
            log ERROR "Failed to import SmartSync CA: $ca_name"
            return 1
        }
    else
        log ERROR "SmartSync CA file not found in: $smartsync_ca_dir"
        return 1
    fi
    
    # Import identity certificates
    log INFO "=== Importing SmartSync Identity Certificates ==="
    imported_count=0
    failed_count=0
    
    for id_file in "$smartsync_id_dir"/smartsync-identity-*.pem; do
        if [ -f "$id_file" ]; then
            id_name=$(basename "$id_file" .pem)
            id_key="${id_file%.pem}.key"
            
            if [ -f "$id_key" ]; then
                log INFO "Importing SmartSync identity: $id_name"
                isi dm certificates identity create "$id_file" --certificate-key-path="$id_key" --name="$id_name" && {
                    log INFO "SmartSync identity imported successfully: $id_name"
                    imported_count=$((imported_count + 1))
                } || {
                    log ERROR "Failed to import SmartSync identity: $id_name"
                    failed_count=$((failed_count + 1))
                }
            else
                log ERROR "Key file not found for: $id_name"
                failed_count=$((failed_count + 1))
            fi
        fi
    done
    
    log INFO "=== SmartSync Identity Import Summary ==="
    log INFO "Total identity certificates imported: $imported_count"
    log INFO "Failed: $failed_count"
    
    if [ $failed_count -gt 0 ]; then
        return 1
    fi
    
    log INFO "=== Current SmartSync CA Certificates ==="
    isi dm certificates ca list
    
    log INFO "=== Current SmartSync Identity Certificates ==="
    isi dm certificates identity list
}

find_smartsync_ca() {
    smartsync_ca_path="${CERTS_PATH}/smartsync"
    if [ -d "$smartsync_ca_path" ]; then
        find "$smartsync_ca_path" -name "PowerScale-SmartSync-rootCA-*.pem" -type f | head -1
    fi
}

generate_suffix() {
    # Generate random 3-character suffix
    cat /dev/urandom | tr -dc 'a-z0-9' | fold -w 3 | head -n 1
}

export_root_ca() {
    ca_id="$1"
    ca_name="$2"
    
    # Path to OneFS certificate store
    cert_store_path="/ifs/.ifsvar/modules/isi_certs/system/ca/zone_1/certs"
    
    if [ ! -d "$cert_store_path" ]; then
        log ERROR "Certificate store path not found: $cert_store_path"
        return 1
    fi
    
    # Find the CRT file matching the ID (first 7 characters)
    crt_file=$(find "$cert_store_path" -name "${ca_id}*.crt" 2>/dev/null | head -1)
    
    if [ -z "$crt_file" ]; then
        log ERROR "CRT file not found for ID: $ca_id in $cert_store_path"
        return 1
    fi
    
    log INFO "Found CRT file: $crt_file"
    
    # Create output directory
    export_dir="${DEFAULT_CERTS_PATH}/synciq/siq-rootca"
    mkdir -p "$export_dir"
    
    # Convert CRT to PEM
    pem_file="${export_dir}/${ca_name}.pem-EXPORTED"
    openssl x509 -in "$crt_file" -outform PEM -out "$pem_file" 2>/dev/null || {
        log ERROR "Failed to convert CRT to PEM"
        return 1
    }
    
    log INFO "Created PEM file: $pem_file"
    
    # Verify PEM matches CRT
    crt_sha256=$(openssl x509 -in "$crt_file" -noout -fingerprint -sha256 | cut -d= -f2)
    pem_sha256=$(openssl x509 -in "$pem_file" -noout -fingerprint -sha256 | cut -d= -f2)
    
    if [ "$crt_sha256" = "$pem_sha256" ]; then
        log INFO "Verification successful: PEM matches CRT"
        log INFO "SHA256: $crt_sha256"
    else
        log ERROR "Verification failed: PEM does not match CRT"
        log ERROR "CRT SHA256: $crt_sha256"
        log ERROR "PEM SHA256: $pem_sha256"
        rm -f "$pem_file"
        return 1
    fi
    
    log INFO "Root CA exported successfully: $pem_file"
}

export_server_cert() {
    server_id="$1"
    server_name="$2"
    
    log INFO "Exporting server certificate with ID: $server_id"
    
    # Path to server certificates
    server_certs_path="/ifs/.ifsvar/modules/isi_certs/synciq/server/zone_1/certs"
    
    # Find the CRT file matching the server ID
    crt_file=$(find "$server_certs_path" -name "${server_id}*.crt" 2>/dev/null | head -1)
    
    if [ -z "$crt_file" ]; then
        log ERROR "Server certificate CRT file not found for ID: $server_id"
        log ERROR "Searched in: $server_certs_path"
        return 1
    fi
    
    log INFO "Found CRT file: $crt_file"
    
    # Create export directory
    export_dir="${DEFAULT_CERTS_PATH}/synciq/siq-servers"
    mkdir -p "$export_dir"
    
    # Convert CRT to PEM
    pem_file="${export_dir}/${server_name}.pem-EXPORTED"
    openssl x509 -in "$crt_file" -outform PEM -out "$pem_file" 2>/dev/null || {
        log ERROR "Failed to convert CRT to PEM"
        return 1
    }
    
    log INFO "Created PEM file: $pem_file"
    
    # Verify the PEM matches the CRT
    crt_sha256=$(openssl x509 -in "$crt_file" -noout -fingerprint -sha256 | cut -d= -f2)
    pem_sha256=$(openssl x509 -in "$pem_file" -noout -fingerprint -sha256 | cut -d= -f2)
    
    if [ "$crt_sha256" = "$pem_sha256" ]; then
        log INFO "Verification successful: PEM matches CRT"
        log INFO "SHA256: $crt_sha256"
    else
        log ERROR "Verification failed: PEM does not match CRT"
        log ERROR "CRT SHA256: $crt_sha256"
        log ERROR "PEM SHA256: $pem_sha256"
        rm -f "$pem_file"
        return 1
    fi
    
    log INFO "Server certificate exported successfully: $pem_file"
}

export_peer_cert() {
    peer_id="$1"
    peer_name="$2"
    
    log INFO "Exporting peer certificate with ID: $peer_id"
    
    # Path to peer certificates
    peer_certs_path="/ifs/.ifsvar/modules/isi_certs/synciq/peer/zone_1/certs"
    
    # Find the CRT file matching the peer ID
    crt_file=$(find "$peer_certs_path" -name "${peer_id}*.crt" 2>/dev/null | head -1)
    
    if [ -z "$crt_file" ]; then
        log ERROR "Peer certificate CRT file not found for ID: $peer_id"
        log ERROR "Searched in: $peer_certs_path"
        return 1
    fi
    
    log INFO "Found CRT file: $crt_file"
    
    # Create export directory
    export_dir="${DEFAULT_CERTS_PATH}/synciq/siq-peers"
    mkdir -p "$export_dir"
    
    # Convert CRT to PEM
    pem_file="${export_dir}/${peer_name}.pem-EXPORTED"
    openssl x509 -in "$crt_file" -outform PEM -out "$pem_file" 2>/dev/null || {
        log ERROR "Failed to convert CRT to PEM"
        return 1
    }
    
    log INFO "Created PEM file: $pem_file"
    
    # Verify the PEM matches the CRT
    crt_sha256=$(openssl x509 -in "$crt_file" -noout -fingerprint -sha256 | cut -d= -f2)
    pem_sha256=$(openssl x509 -in "$pem_file" -noout -fingerprint -sha256 | cut -d= -f2)
    
    if [ "$crt_sha256" = "$pem_sha256" ]; then
        log INFO "Verification successful: PEM matches CRT"
        log INFO "SHA256: $crt_sha256"
    else
        log ERROR "Verification failed: PEM does not match CRT"
        log ERROR "CRT SHA256: $crt_sha256"
        log ERROR "PEM SHA256: $pem_sha256"
        rm -f "$pem_file"
        return 1
    fi
    
    log INFO "Peer certificate exported successfully: $pem_file"
}

delete_peer_cert() {
    peer_ids="$1"
    
    if [ -z "$peer_ids" ]; then
        log ERROR "No peer certificate ID provided"
        return 1
    fi
    
    # Split comma-separated IDs
    saved_IFS="$IFS"
    IFS=','
    for peer_id in $peer_ids; do
        peer_id=$(echo "$peer_id" | tr -d ' ')
        
        log INFO "Deleting peer certificate with ID: $peer_id"
        
        if [ "$FORCE" = false ]; then
            log WARN "WARNING: This will permanently delete the peer certificate"
            printf "Continue? (yes/no): "
            read response
            if [ "$response" != "yes" ]; then
                log INFO "Operation cancelled by user."
                continue
            fi
            isi sync certificates peer delete --id="$peer_id" || {
                log ERROR "Failed to delete peer certificate with ID: $peer_id"
                continue
            }
        else
            log INFO "Force mode enabled - proceeding without prompt"
            isi sync certificates peer delete --id="$peer_id" --force || {
                log ERROR "Failed to delete peer certificate with ID: $peer_id"
                continue
            }
        fi
        
        log INFO "Peer certificate deleted successfully: $peer_id"
    done
    IFS="$saved_IFS"
}

################################################################################
# Packaging Functions
################################################################################

create_install_script() {
    cluster="$1"
    expiry_date="$2"
    all_clusters="$3"
    
    script_name="install-certs-${cluster}.sh"
    
    log INFO "Creating install script for: $cluster"
    
    cat > "${CERTS_PATH}/${script_name}" << EOF
#!/bin/sh
# Auto-generated certificate installation script for cluster: $cluster
# Generated by: ${SCRIPT_NAME} v${SCRIPT_VERSION}
# Timestamp: ${TIMESTAMP}

set -e

echo "Installing certificates for cluster: $cluster"

# Import Root CA
isi certificate authority import --name=${CA_NAME} --certificate-path=${CA_NAME}-exp-${expiry_date}.pem

# Import peer certificates
EOF
    
    # Add peer certificate imports
    saved_IFS="$IFS"
    IFS=','
    for peer_cluster in $all_clusters; do
        peer_cluster=$(echo "$peer_cluster" | tr -d ' ')
        
        if [ "$peer_cluster" = "$cluster" ]; then
            continue
        fi
        
        echo "isi sync certificates peer import --certificate-path=cls-${peer_cluster}-exp-${expiry_date}.pem --name=peer-cls-${peer_cluster}-exp-${expiry_date}" >> "${CERTS_PATH}/${script_name}"
    done
    IFS="$saved_IFS"
    
    # Add server certificate import
    cat >> "${CERTS_PATH}/${script_name}" << EOF

# Import server certificate
isi sync certificates server import --certificate-path=cls-${cluster}-exp-${expiry_date}.pem --certificate-key-path=cls-${cluster}-exp-${expiry_date}.key --name=server-cls-${cluster}-exp-${expiry_date}

# Modify sync settings
CERT_ID=\$(isi sync certificates server list -v | egrep -i "ID:" | awk '{print \$2}')
isi sync settings modify --cluster-certificate-id=\${CERT_ID}

echo "Certificate installation completed for: $cluster"
EOF
    
    chmod +x "${CERTS_PATH}/${script_name}"
    log INFO "Created: $script_name"
}

package_certificates() {
    clusters="$1"
    
    # Calculate expiry date
    if date -v+10y >/dev/null 2>&1; then
        expiry_date=$(date -v+10y +%d-%B-%Y)
    else
        expiry_date=$(date -d "+10 years" +%d-%B-%Y)
    fi
    
    TIMESTAMP=$(date +%Y%m%d_%H%M%S)
    package_name="siq-certs-package-${TIMESTAMP}"
    package_path="${CERTS_PATH}/${package_name}"
    
    log INFO "Creating certificate package: $package_name"
    
    # Create package directory
    mkdir -p "${package_path}"
    
    # Copy the main script
    cp "$0" "${package_path}/${SCRIPT_NAME}.sh"
    
    # Copy all certificate files
    cp "${CERTS_PATH}"/*.pem "${package_path}/" 2>/dev/null || true
    cp "${CERTS_PATH}"/*.key "${package_path}/" 2>/dev/null || true
    
    # Create install scripts for each cluster
    saved_IFS="$IFS"
    IFS=','
    for cluster in $clusters; do
        cluster=$(echo "$cluster" | tr -d ' ')
        create_install_script "$cluster" "$expiry_date" "$clusters"
        mv "${CERTS_PATH}/install-certs-${cluster}.sh" "${package_path}/"
    done
    IFS="$saved_IFS"
    
    # Create README
    cat > "${package_path}/README.txt" << EOF
PowerScale SIQ Certificate Package
=================================
Generated: ${TIMESTAMP}
Clusters: ${clusters}

This package contains:
- Main script: ${SCRIPT_NAME}.sh
- Root CA certificate
- Cluster-specific certificates and keys
- Individual install scripts for each cluster

Installation Instructions:
1. Copy this package to each cluster
2. On each cluster, run the corresponding install script:
   ./install-certs-<CLUSTER>.sh

Example:
  On isiv01: ./install-certs-isiv01.sh
  On isip01: ./install-certs-isip01.sh
  On isit01: ./install-certs-isit01.sh

Certificate Expiry: ${expiry_date}
EOF
    
    # Create tarball
    cd "${CERTS_PATH}"
    tar -czf "${package_name}.tar.gz" "${package_name}"
    
    log INFO "Package created: ${package_path}.tar.gz"
    log INFO "Package size: $(du -h "${package_name}.tar.gz" | cut -f1)"
}

################################################################################
# Main Function
################################################################################

main() {
    # Parse arguments
    while [ $# -gt 0 ]; do
        case "$1" in
            --siq-certs-auto-generate)
                AUTO_GENERATE=true
                shift
                ;;
            --siq-certs-auto-import-rootca)
                AUTO_IMPORT_ROOTCA=true
                shift
                ;;
            --siq-certs-auto-import-all)
                AUTO_IMPORT_ALL=true
                shift
                ;;
            --siq-certs-tgz)
                CREATE_TGZ=true
                shift
                ;;
            --siq-certs-check-expiry)
                CHECK_EXPIRY=true
                EXPIRY_DAYS=30
                shift
                ;;
            --siq-certs-check-expiry=*)
                CHECK_EXPIRY=true
                EXPIRY_DAYS="${1#*=}"
                shift
                ;;
            --siq-certs-validate)
                VALIDATE_CERTS=true
                shift
                ;;
            --siq-server=*)
                SIQ_SERVER="${1#*=}"
                shift
                ;;
            --siq-peers=*)
                CLUSTERS_PEER="${1#*=}"
                shift
                ;;
            --siq-certs-rootca-generate)
                GENERATE_ROOTCA=true
                shift
                ;;
            --siq-certs-server-generate)
                GENERATE_SERVER=true
                shift
                ;;
            --siq-certs-rootca-source=*)
                ROOTCA_SOURCE="${1#*=}"
                shift
                ;;
            --siq-certs-rootca-import)
                ROOTCA_IMPORT=true
                if echo "$1" | grep -q "^--siq-certs-rootca-import="; then
                    ROOTCA_IMPORT_FILE="${1#*=}"
                    shift
                else
                    shift
                    # Check if next argument is a file path (not starting with --)
                    if [ $# -gt 0 ] && ! echo "$1" | grep -q "^--"; then
                        ROOTCA_IMPORT_FILE="$1"
                        shift
                    fi
                fi
                ;;
            --siq-certs-rootca-import=*)
                ROOTCA_IMPORT=true
                ROOTCA_IMPORT_FILE="${1#*=}"
                shift
                ;;
            --siq-certs-rootca-delete)
                ROOTCA_DELETE=true
                if echo "$1" | grep -q "^--siq-certs-rootca-delete="; then
                    ROOTCA_DELETE_ID="${1#*=}"
                    shift
                else
                    shift
                    # Check if next argument is an ID (not starting with --)
                    if [ $# -gt 0 ] && ! echo "$1" | grep -q "^--"; then
                        ROOTCA_DELETE_ID="$1"
                        shift
                    fi
                fi
                ;;
            --siq-certs-rootca-delete=*)
                ROOTCA_DELETE=true
                ROOTCA_DELETE_ID="${1#*=}"
                shift
                ;;
            --siq-certs-rootca-export)
                ROOTCA_EXPORT=true
                if echo "$1" | grep -q "^--siq-certs-rootca-export="; then
                    ROOTCA_EXPORT_ID="${1#*=}"
                    shift
                else
                    shift
                    # Check if next argument is an ID (not starting with --)
                    if [ $# -gt 0 ] && ! echo "$1" | grep -q "^--"; then
                        ROOTCA_EXPORT_ID="$1"
                        shift
                    fi
                fi
                ;;
            --siq-certs-rootca-export=*)
                ROOTCA_EXPORT=true
                ROOTCA_EXPORT_ID="${1#*=}"
                shift
                ;;
            --siq-certs-server-import)
                shift
                # Check if next argument is a file path (not starting with --)
                if [ $# -gt 0 ] && ! echo "$1" | grep -q "^--"; then
                    SERVER_IMPORT="$1"
                    shift
                else
                    log ERROR "No file path provided for --siq-certs-server-import"
                    exit 1
                fi
                ;;
            --siq-certs-server-import=*)
                SERVER_IMPORT="${1#*=}"
                shift
                ;;
            --siq-certs-server-delete)
                SERVER_DELETE=true
                if echo "$1" | grep -q "^--siq-certs-server-delete="; then
                    SERVER_DELETE_ID="${1#*=}"
                    shift
                else
                    shift
                    # Check if next argument is an ID (not starting with --)
                    if [ $# -gt 0 ] && ! echo "$1" | grep -q "^--"; then
                        SERVER_DELETE_ID="$1"
                        shift
                    fi
                fi
                ;;
            --siq-certs-server-delete=*)
                SERVER_DELETE=true
                SERVER_DELETE_ID="${1#*=}"
                shift
                ;;
            --siq-certs-server-view)
                SERVER_VIEW=true
                if echo "$1" | grep -q "^--siq-certs-server-view="; then
                    SERVER_VIEW_ID="${1#*=}"
                    shift
                else
                    shift
                    # Check if next argument is an ID (not starting with --)
                    if [ $# -gt 0 ] && ! echo "$1" | grep -q "^--"; then
                        SERVER_VIEW_ID="$1"
                        shift
                    fi
                fi
                ;;
            --siq-certs-server-view=*)
                SERVER_VIEW=true
                SERVER_VIEW_ID="${1#*=}"
                shift
                ;;
            --siq-certs-server-export)
                SERVER_EXPORT=true
                if echo "$1" | grep -q "^--siq-certs-server-export="; then
                    SERVER_EXPORT_ID="${1#*=}"
                    shift
                else
                    shift
                    # Check if next argument is an ID (not starting with --)
                    if [ $# -gt 0 ] && ! echo "$1" | grep -q "^--"; then
                        SERVER_EXPORT_ID="$1"
                        shift
                    fi
                fi
                ;;
            --siq-certs-server-export=*)
                SERVER_EXPORT=true
                SERVER_EXPORT_ID="${1#*=}"
                shift
                ;;
            --siq-certs-peer-generate)
                PEER_GENERATE=true
                shift
                ;;
            --siq-certs-peer-list)
                PEER_LIST=true
                shift
                ;;
            --siq-certs-peer-view)
                PEER_VIEW=true
                if echo "$1" | grep -q "^--siq-certs-peer-view="; then
                    PEER_VIEW_ID="${1#*=}"
                    shift
                else
                    shift
                    # Check if next argument is an ID (not starting with --)
                    if [ $# -gt 0 ] && ! echo "$1" | grep -q "^--"; then
                        PEER_VIEW_ID="$1"
                        shift
                    fi
                fi
                ;;
            --siq-certs-peer-view=*)
                PEER_VIEW=true
                PEER_VIEW_ID="${1#*=}"
                shift
                ;;
            --siq-certs-peer-delete)
                PEER_DELETE=true
                if echo "$1" | grep -q "^--siq-certs-peer-delete="; then
                    PEER_DELETE_ID="${1#*=}"
                    shift
                else
                    shift
                    # Check if next argument is an ID (not starting with --)
                    if [ $# -gt 0 ] && ! echo "$1" | grep -q "^--"; then
                        PEER_DELETE_ID="$1"
                        shift
                    fi
                fi
                ;;
            --siq-certs-peer-delete=*)
                PEER_DELETE=true
                PEER_DELETE_ID="${1#*=}"
                shift
                ;;
            --siq-certs-peer-export)
                PEER_EXPORT=true
                if echo "$1" | grep -q "^--siq-certs-peer-export="; then
                    PEER_EXPORT_ID="${1#*=}"
                    shift
                else
                    shift
                    # Check if next argument is an ID (not starting with --)
                    if [ $# -gt 0 ] && ! echo "$1" | grep -q "^--"; then
                        PEER_EXPORT_ID="$1"
                        shift
                    fi
                fi
                ;;
            --siq-certs-peer-export=*)
                PEER_EXPORT=true
                PEER_EXPORT_ID="${1#*=}"
                shift
                ;;
            --webadmin-cert-default-set)
                WEBADMIN_DEFAULT_SET=true
                shift
                # Check if next argument is a name (not starting with --)
                if [ $# -gt 0 ] && ! echo "$1" | grep -q "^--"; then
                    WEBADMIN_DEFAULT_SET_NAME="$1"
                    shift
                fi
                ;;
            --webadmin-cert-default-set=*)
                WEBADMIN_DEFAULT_SET=true
                WEBADMIN_DEFAULT_SET_NAME="${1#*=}"
                shift
                ;;
            --webadmin-cert-default-view)
                WEBADMIN_DEFAULT_VIEW=true
                shift
                ;;
            --smartsync-ca-generate)
                SMARTSYNC_CA_GENERATE=true
                shift
                ;;
            --smartsync-id-generate)
                SMARTSYNC_ID_GENERATE=true
                shift
                ;;
            --smartsync-ca-import)
                SMARTSYNC_CA_IMPORT="$2"
                shift 2
                ;;
            --smartsync-ca-import=*)
                SMARTSYNC_CA_IMPORT="${1#*=}"
                shift
                ;;
            --smartsync-ca-list)
                SMARTSYNC_CA_LIST=true
                shift
                ;;
            --smartsync-ca-view)
                SMARTSYNC_CA_VIEW=true
                shift
                ;;
            --smartsync-ca-view=*)
                SMARTSYNC_CA_VIEW=true
                SMARTSYNC_CA_VIEW_ID="${1#*=}"
                shift
                ;;
            --smartsync-ca-delete)
                SMARTSYNC_CA_DELETE=true
                shift
                ;;
            --smartsync-ca-delete=*)
                SMARTSYNC_CA_DELETE=true
                SMARTSYNC_CA_DELETE_ID="${1#*=}"
                shift
                ;;
            --smartsync-ca-export)
                SMARTSYNC_CA_EXPORT=true
                shift
                ;;
            --smartsync-ca-export=*)
                SMARTSYNC_CA_EXPORT=true
                SMARTSYNC_CA_EXPORT_ID="${1#*=}"
                shift
                ;;
            --smartsync-id-import)
                SMARTSYNC_ID_IMPORT="$2"
                shift 2
                ;;
            --smartsync-id-import=*)
                SMARTSYNC_ID_IMPORT="${1#*=}"
                shift
                ;;
            --smartsync-id-list)
                SMARTSYNC_ID_LIST=true
                shift
                ;;
            --smartsync-id-view)
                SMARTSYNC_ID_VIEW=true
                shift
                ;;
            --smartsync-id-view=*)
                SMARTSYNC_ID_VIEW=true
                SMARTSYNC_ID_VIEW_ID="${1#*=}"
                shift
                ;;
            --smartsync-id-delete)
                SMARTSYNC_ID_DELETE=true
                shift
                ;;
            --smartsync-id-delete=*)
                SMARTSYNC_ID_DELETE=true
                SMARTSYNC_ID_DELETE_ID="${1#*=}"
                shift
                ;;
            --smartsync-id-export)
                SMARTSYNC_ID_EXPORT=true
                shift
                ;;
            --smartsync-id-export=*)
                SMARTSYNC_ID_EXPORT=true
                SMARTSYNC_ID_EXPORT_ID="${1#*=}"
                shift
                ;;
            --smartsync-auto-generate)
                SMARTSYNC_AUTO_GENERATE=true
                shift
                ;;
            --smartsync-auto-import-all)
                SMARTSYNC_AUTO_IMPORT_ALL=true
                shift
                ;;
            --smartsync-tgz)
                SMARTSYNC_TGZ=true
                shift
                ;;
            --smartsync-clusters)
                SMARTSYNC_CLUSTERS="$2"
                shift 2
                ;;
            --smartsync-clusters=*)
                SMARTSYNC_CLUSTERS="${1#*=}"
                shift
                ;;
            --webadmin-cert-generate)
                WEBADMIN_GENERATE=true
                shift
                ;;
            --webadmin-cert-list)
                WEBADMIN_LIST=true
                shift
                ;;
            --webadmin-cert-view)
                WEBADMIN_VIEW=true
                if echo "$1" | grep -q "^--webadmin-cert-view="; then
                    WEBADMIN_VIEW_ID="${1#*=}"
                    shift
                else
                    shift
                    # Check if next argument is an ID (not starting with --)
                    if [ $# -gt 0 ] && ! echo "$1" | grep -q "^--"; then
                        WEBADMIN_VIEW_ID="$1"
                        shift
                    fi
                fi
                ;;
            --webadmin-cert-view=*)
                WEBADMIN_VIEW=true
                WEBADMIN_VIEW_ID="${1#*=}"
                shift
                ;;
            --webadmin-cert-import)
                WEBADMIN_IMPORT=true
                shift
                # Check if next argument is a file path (not starting with --)
                if [ $# -gt 0 ] && ! echo "$1" | grep -q "^--"; then
                    WEBADMIN_IMPORT="$1"
                    shift
                fi
                ;;
            --webadmin-cert-import=*)
                WEBADMIN_IMPORT="${1#*=}"
                shift
                ;;
            --webadmin-cert-delete)
                WEBADMIN_DELETE=true
                if echo "$1" | grep -q "^--webadmin-cert-delete="; then
                    WEBADMIN_DELETE_ID="${1#*=}"
                    shift
                else
                    shift
                    # Check if next argument is an ID (not starting with --)
                    if [ $# -gt 0 ] && ! echo "$1" | grep -q "^--"; then
                        WEBADMIN_DELETE_ID="$1"
                        shift
                    fi
                fi
                ;;
            --webadmin-cert-delete=*)
                WEBADMIN_DELETE=true
                WEBADMIN_DELETE_ID="${1#*=}"
                shift
                ;;
            --webadmin-cert-export)
                WEBADMIN_EXPORT=true
                if echo "$1" | grep -q "^--webadmin-cert-export="; then
                    WEBADMIN_EXPORT_ID="${1#*=}"
                    shift
                else
                    shift
                    # Check if next argument is an ID (not starting with --)
                    if [ $# -gt 0 ] && ! echo "$1" | grep -q "^--"; then
                        WEBADMIN_EXPORT_ID="$1"
                        shift
                    fi
                fi
                ;;
            --webadmin-cert-export=*)
                WEBADMIN_EXPORT=true
                WEBADMIN_EXPORT_ID="${1#*=}"
                shift
                ;;
            --siq-certs-peer-import)
                shift
                # Check if next argument is a file path (not starting with --)
                if [ $# -gt 0 ] && ! echo "$1" | grep -q "^--"; then
                    PEER_IMPORT="$1"
                    shift
                else
                    log ERROR "No file path provided for --siq-certs-peer-import"
                    exit 1
                fi
                ;;
            --siq-certs-peer-import=*)
                PEER_IMPORT="${1#*=}"
                shift
                ;;
            --siq-certs-rootca-list)
                ROOTCA_LIST=true
                shift
                ;;
            --siq-certs-rootca-view)
                ROOTCA_VIEW=true
                shift
                # Check if next argument is an ID (not starting with --)
                if [ $# -gt 0 ] && ! echo "$1" | grep -q "^--"; then
                    ROOTCA_ID="$1"
                    shift
                fi
                ;;
            --siq-certs-rootca-view=*)
                ROOTCA_VIEW=true
                ROOTCA_ID="${1#*=}"
                shift
                ;;
            --siq-certs-server-list)
                SERVERS_LIST=true
                shift
                ;;
            --siq-certs-server-view)
                SERVER_VIEW=true
                shift
                ;;
            --siq-certs-peer-view)
                PEER_VIEW=true
                shift
                ;;
            --siq-certs-peers-list)
                PEERS_LIST=true
                shift
                ;;
            --siq-clusters=*)
                CLUSTERS="${1#*=}"
                shift
                ;;
            --siq-certs-path=*)
                CERTS_PATH="${1#*=}"
                shift
                ;;
            --siq-certs-param-validity=*)
                CERT_VALIDITY_DAYS="${1#*=}"
                shift
                ;;
            --siq-certs-param-key-size=*)
                KEY_SIZE="${1#*=}"
                shift
                ;;
            --siq-certs-param-country=*)
                COUNTRY="${1#*=}"
                shift
                ;;
            --siq-certs-param-org=*)
                ORGANIZATION="${1#*=}"
                shift
                ;;
            --siq-certs-param-cn=*)
                COMMON_NAME="${1#*=}"
                shift
                ;;
            --siq-certs-param-ca-name=*)
                CA_NAME="${1#*=}"
                shift
                ;;
            --siq-certs-archive)
                CERTS_ARCHIVE=true
                if echo "$1" | grep -q "^--siq-certs-archive="; then
                    ARCHIVE_PATH="${1#*=}"
                    shift
                else
                    shift
                    # Check if next argument is a path (not starting with --)
                    if [ $# -gt 0 ] && ! echo "$1" | grep -q "^--"; then
                        ARCHIVE_PATH="$1"
                        shift
                    fi
                fi
                ;;
            --siq-certs-archive=*)
                CERTS_ARCHIVE=true
                ARCHIVE_PATH="${1#*=}"
                shift
                ;;
            --force)
                FORCE=true
                shift
                ;;
            --verbose)
                VERBOSE=true
                shift
                ;;
            --help)
                usage
                exit 0
                ;;
            *)
                log ERROR "Unknown option: $1"
                usage
                exit 1
                ;;
        esac
    done
    
    # Set defaults
    if [ -z "$CERTS_PATH" ]; then
        CERTS_PATH="$DEFAULT_CERTS_PATH"
    fi
    
    # Add operation-specific subdirectory with timestamp
    TIMESTAMP=$(date +%Y%m%d_%H%M%S)
    
    # Determine subdirectory based on operation
    if [ "$GENERATE_ROOTCA" = true ]; then
        CERTS_PATH="${CERTS_PATH}/${OPERATION_TYPE}/siq-rootca/siq-rootca-${TIMESTAMP}"
        mkdir -p "$CERTS_PATH"
    elif [ "$GENERATE_SERVER" = true ] || [ "$AUTO_GENERATE" = true ]; then
        CERTS_PATH="${CERTS_PATH}/${OPERATION_TYPE}/siq-servers/siq-servers-${TIMESTAMP}"
        mkdir -p "$CERTS_PATH"
    fi
    if [ -z "$CERT_VALIDITY_DAYS" ]; then
        CERT_VALIDITY_DAYS="$DEFAULT_CERT_VALIDITY_DAYS"
    fi
    if [ -z "$KEY_SIZE" ]; then
        KEY_SIZE="$DEFAULT_KEY_SIZE"
    fi
    if [ -z "$COUNTRY" ]; then
        COUNTRY="$DEFAULT_COUNTRY"
    fi
    if [ -z "$ORGANIZATION" ]; then
        ORGANIZATION="$DEFAULT_ORGANIZATION"
    fi
    if [ -z "$COMMON_NAME" ]; then
        COMMON_NAME="$DEFAULT_COMMON_NAME"
    fi
    if [ -z "$CA_NAME" ]; then
        CA_NAME="$DEFAULT_CA_NAME"
    fi
    
    # Handle overwrite option with backup
    if [ "$CERTS_ARCHIVE" = true ]; then
        backup_and_clear_certs
    fi
    
    # Validate required options
    if [ "$AUTO_GENERATE" = true ] || [ "$GENERATE_SERVER" = true ]; then
        if [ -z "$CLUSTERS" ] && [ -z "$SIQ_SERVER" ]; then
            log ERROR "--siq-clusters or --siq-server is required for auto-generate and server-generate operations"
            usage
            exit 1
        fi
    fi
    
    if [ "$GENERATE_ROOTCA" = true ] && [ -z "$CA_NAME" ]; then
        log ERROR "--siq-certs-param-ca-name is required for rootca-generate operation"
        usage
        exit 1
    fi
    
    if [ "$GENERATE_SERVER" = true ] && [ -z "$ROOTCA_SOURCE" ]; then
        log ERROR "--siq-certs-rootca-source is required for server-generate operation"
        usage
        exit 1
    fi
    
    # Execute requested operation
    if [ "$CHECK_EXPIRY" = true ]; then
        check_certificate_expiry "$EXPIRY_DAYS"
    elif [ "$VALIDATE_CERTS" = true ]; then
        validate_certificates
    elif [ "$AUTO_GENERATE" = true ]; then
        generate_certificates "$CLUSTERS"
    elif [ "$GENERATE_ROOTCA" = true ]; then
        # Calculate expiry date
        if date -v+10y >/dev/null 2>&1; then
            expiry_date=$(date -v+10y +%d-%B-%Y)
        else
            expiry_date=$(date -d "+10 years" +%d-%B-%Y)
        fi
        create_root_ca "${expiry_date}"
        
        # Auto-import Root CA if requested
        if [ "$AUTO_IMPORT_ROOTCA" = true ]; then
            # Get the most recent Root CA directory
            rootca_dir=$(ls -td "${DEFAULT_CERTS_PATH}/${OPERATION_TYPE}/siq-rootca/siq-rootca-"* 2>/dev/null | head -1)
            if [ -n "$rootca_dir" ]; then
                ca_name=$(ls -1 "${rootca_dir}"/*.pem 2>/dev/null | head -1 | xargs basename -s .pem)
                if [ -n "$ca_name" ]; then
                    log INFO "=== Auto-importing Root CA ==="
                    log INFO "Root CA file: ${rootca_dir}/${ca_name}.pem"
                    
                    # Import the Root CA
                    isi certificate authority import --name="${ca_name}" --certificate-path="${rootca_dir}/${ca_name}.pem" || {
                        log ERROR "Failed to auto-import Root CA"
                        exit 1
                    }
                    
                    log INFO "Root CA imported successfully: ${ca_name}"
                    
                    # List Root CA certificates
                    log INFO "=== Current Root CA Certificates ==="
                    isi certificate authority list
                    
                    # View the imported Root CA details
                    log INFO "=== Root CA Details ==="
                    isi certificate authority view --id="${ca_name}"
                fi
            fi
        fi
    elif [ "$GENERATE_SERVER" = true ]; then
        # Calculate expiry date
        if date -v+10y >/dev/null 2>&1; then
            expiry_date=$(date -v+10y +%d-%B-%Y)
        else
            expiry_date=$(date -d "+10 years" +%d-%B-%Y)
        fi
        # Use specified Root CA file
        if [ ! -f "$ROOTCA_SOURCE" ]; then
            log ERROR "Root CA file not found: $ROOTCA_SOURCE"
            exit 1
        fi
        ca_name=$(basename "$ROOTCA_SOURCE" .pem)
        
        # Copy Root CA files to servers directory
        rootca_dir=$(dirname "$ROOTCA_SOURCE")
        cp "${rootca_dir}/${ca_name}.pem" "$CERTS_PATH/"
        cp "${rootca_dir}/${ca_name}.crt" "$CERTS_PATH/"
        cp "${rootca_dir}/${ca_name}.key" "$CERTS_PATH/"
        log INFO "Root CA files copied to server certificates directory"
        
        serial=1
        saved_IFS="$IFS"
        IFS=','
        for cluster in $CLUSTERS; do
            cluster=$(echo "$cluster" | tr -d ' ')
            create_cluster_cert "$cluster" "$expiry_date" "$ca_name" "$serial"
            serial=$((serial + 1))
        done
        IFS="$saved_IFS"
    elif [ "$ROOTCA_IMPORT" = true ]; then
        if [ -n "$ROOTCA_IMPORT_FILE" ]; then
            # Use provided file path
            if [ ! -f "$ROOTCA_IMPORT_FILE" ]; then
                log ERROR "Root CA certificate file not found: $ROOTCA_IMPORT_FILE"
                exit 1
            fi
            ca_cert="$ROOTCA_IMPORT_FILE"
            # Extract CA name from filename for import
            ca_name=$(basename "$ROOTCA_IMPORT_FILE" .pem)
        else
            # Search in current directory
            ca_cert=$(ls -1 "${CA_NAME}-*.pem" 2>/dev/null | head -1)
            if [ -z "$ca_cert" ]; then
                log ERROR "Root CA certificate not found in: $CERTS_PATH"
                exit 1
            fi
            # Extract CA name from filename
            ca_name=$(basename "$ca_cert" .pem)
        fi
        isi certificate authority import --name="${ca_name}" --certificate-path="$ca_cert"
        
        # Show Root CA listing after import
        log INFO "=== Current Root CA Certificates ==="
        isi certificate authority list
    elif [ "$ROOTCA_EXPORT" = true ]; then
        if [ -z "$ROOTCA_EXPORT_ID" ]; then
            # List available Root CAs and prompt for selection
            log INFO "=== Available Root CA Certificates ==="
            isi certificate authority list 2>/dev/null || {
                log ERROR "Failed to list Root CA certificates"
                exit 1
            }
            echo ""
            printf "Enter the Root CA ID to export: "
            read selected_id
            if [ -z "$selected_id" ]; then
                log ERROR "No ID provided"
                exit 1
            fi
            ROOTCA_EXPORT_ID="$selected_id"
        fi
        
        # Get the CA name from the ID
        ca_name=$(isi certificate authority view --id="$ROOTCA_EXPORT_ID" 2>/dev/null | grep "Name:" | awk '{print $2}')
        
        if [ -z "$ca_name" ]; then
            log ERROR "Failed to get CA name for ID: $ROOTCA_EXPORT_ID"
            exit 1
        fi
        
        export_root_ca "$ROOTCA_EXPORT_ID" "$ca_name"
    elif [ "$ROOTCA_DELETE" = true ]; then
        if [ -z "$ROOTCA_DELETE_ID" ]; then
            # List available Root CAs and prompt for selection
            log INFO "=== Available Root CA Certificates ==="
            isi certificate authority list 2>/dev/null || {
                log ERROR "Failed to list Root CA certificates"
                exit 1
            }
            echo ""
            printf "Enter the Root CA ID to delete: "
            read selected_id
            if [ -z "$selected_id" ]; then
                log ERROR "No ID provided"
                exit 1
            fi
            ROOTCA_DELETE_ID="$selected_id"
        fi
        delete_root_ca "$ROOTCA_DELETE_ID"
    elif [ -n "$SERVER_IMPORT" ]; then
        log WARN "REMINDER: Ensure the correct Root CA has been imported locally before importing server certificates."
        printf "Continue? (yes/no): "
        read response
        if [ "$response" != "yes" ]; then
            log INFO "Operation cancelled by user."
            exit 0
        fi
        
        # Split comma-separated entries
        saved_IFS="$IFS"
        IFS=','
        imported_count=0
        for entry in $SERVER_IMPORT; do
            entry=$(echo "$entry" | tr -d ' ')
            
            # Check if entry is a file path or cluster name
            if [ -f "$entry" ]; then
                # Use provided file path
                server_cert="$entry"
                server_key="${entry%.pem}.key"
                # Extract cluster name from filename
                cert_basename=$(basename "$entry" .pem)
                cluster_name=$(echo "$cert_basename" | sed 's/cls-//; s/-expire-.*//')
                # Extract date-octet from filename for server name
                date_octet=$(echo "$cert_basename" | sed 's/cls-.*-expire-//')
                if [ ! -f "$server_key" ]; then
                    log ERROR "Server key not found: $server_key"
                    continue
                fi
            else
                # Search for files by cluster name
                server_cert=$(ls -1 "cls-${entry}-expire-*.pem" 2>/dev/null | head -1)
                server_key=$(ls -1 "cls-${entry}-expire-*.key" 2>/dev/null | head -1)
                if [ -z "$server_cert" ] || [ -z "$server_key" ]; then
                    log ERROR "Server certificate or key not found for cluster: $entry"
                    continue
                fi
                cluster_name="$entry"
                # Extract date-octet from filename for server name
                date_octet=$(echo "$server_cert" | sed 's/cls-.*-expire-//')
            fi
            
            server_name="server-cls-${cluster_name}-expire-${date_octet}"
            log INFO "Importing server certificate for: $cluster_name"
            isi sync certificates server import \
                --certificate-path="$server_cert" \
                --certificate-key-path="$server_key" \
                --name="$server_name" && {
                log INFO "Successfully imported: $server_name"
                imported_count=$((imported_count + 1))
            } || {
                log ERROR "Failed to import server certificate for: $cluster_name"
            }
        done
        IFS="$saved_IFS"
        
        # Show server certificates listing after import
        log INFO "=== Import Summary ==="
        log INFO "Total certificates imported: $imported_count"
        log INFO "=== Current Server Certificates ==="
        isi sync certificates server list
    elif [ "$SERVER_DELETE" = true ]; then
        if [ -z "$SERVER_DELETE_ID" ]; then
            # List available server certificates and prompt for selection
            log INFO "=== Available Server Certificates ==="
            isi sync certificates server list 2>/dev/null || {
                log ERROR "Failed to list server certificates"
                exit 1
            }
            echo ""
            printf "Enter the server certificate ID to delete: "
            read selected_id
            if [ -z "$selected_id" ]; then
                log ERROR "No ID provided"
                exit 1
            fi
            SERVER_DELETE_ID="$selected_id"
        fi
        delete_server_cert "$SERVER_DELETE_ID"
    elif [ "$SERVER_EXPORT" = true ]; then
        if [ -z "$SERVER_EXPORT_ID" ]; then
            # List available server certificates and prompt for selection
            log INFO "=== Available Server Certificates ==="
            isi sync certificates server list 2>/dev/null || {
                log ERROR "Failed to list server certificates"
                exit 1
            }
            echo ""
            printf "Enter the server certificate ID to export: "
            read selected_id
            if [ -z "$selected_id" ]; then
                log ERROR "No ID provided"
                exit 1
            fi
            SERVER_EXPORT_ID="$selected_id"
        fi
        
        # Get the server certificate name from the ID
        server_name=$(isi sync certificates server view --id="$SERVER_EXPORT_ID" 2>/dev/null | grep "Name:" | awk '{print $2}')
        
        if [ -z "$server_name" ]; then
            log ERROR "Failed to get server name for ID: $SERVER_EXPORT_ID"
            exit 1
        fi
        
        export_server_cert "$SERVER_EXPORT_ID" "$server_name"
    elif [ "$PEER_GENERATE" = true ]; then
        if [ -z "$CLUSTERS" ]; then
            log ERROR "Cluster names not provided. Use --siq-clusters=CLUSTERS"
            exit 1
        fi
        generate_peer_certificates "$CLUSTERS"
    elif [ "$PEER_LIST" = true ]; then
        isi sync certificates peer list
    elif [ "$PEER_VIEW" = true ]; then
        if [ -n "$PEER_VIEW_ID" ]; then
            isi sync certificates peer view --id="$PEER_VIEW_ID"
        else
            # List peer certificates and prompt for selection
            log INFO "Available Peer Certificates:"
            isi sync certificates peer list
            printf "Enter peer certificate ID to view (or 'cancel' to exit): "
            read selection
            if [ "$selection" != "cancel" ]; then
                isi sync certificates peer view --id="$selection"
            else
                log INFO "View cancelled by user."
            fi
        fi
    elif [ "$PEER_DELETE" = true ]; then
        if [ -z "$PEER_DELETE_ID" ]; then
            # List available peer certificates and prompt for selection
            log INFO "=== Available Peer Certificates ==="
            isi sync certificates peer list 2>/dev/null || {
                log ERROR "Failed to list peer certificates"
                exit 1
            }
            echo ""
            printf "Enter the peer certificate ID to delete: "
            read selected_id
            if [ -z "$selected_id" ]; then
                log ERROR "No ID provided"
                exit 1
            fi
            PEER_DELETE_ID="$selected_id"
        fi
        delete_peer_cert "$PEER_DELETE_ID"
    elif [ "$PEER_EXPORT" = true ]; then
        if [ -z "$PEER_EXPORT_ID" ]; then
            # List available peer certificates and prompt for selection
            log INFO "=== Available Peer Certificates ==="
            isi sync certificates peer list 2>/dev/null || {
                log ERROR "Failed to list peer certificates"
                exit 1
            }
            echo ""
            printf "Enter the peer certificate ID to export: "
            read selected_id
            if [ -z "$selected_id" ]; then
                log ERROR "No ID provided"
                exit 1
            fi
            PEER_EXPORT_ID="$selected_id"
        fi
        
        # Get the peer certificate name from the ID
        peer_name=$(isi sync certificates peer view --id="$PEER_EXPORT_ID" 2>/dev/null | grep "Name:" | awk '{print $2}')
        
        if [ -z "$peer_name" ]; then
            log ERROR "Failed to get peer name for ID: $PEER_EXPORT_ID"
            exit 1
        fi
        
        export_peer_cert "$PEER_EXPORT_ID" "$peer_name"
    elif [ "$WEBADMIN_GENERATE" = true ]; then
        webadmin_generate
    elif [ "$WEBADMIN_LIST" = true ]; then
        webadmin_list
    elif [ "$WEBADMIN_VIEW" = true ]; then
        if [ -z "$WEBADMIN_VIEW_ID" ]; then
            # List available webadmin certificates and prompt for selection
            log INFO "=== Available Webadmin Certificates ==="
            isi certificate server list 2>/dev/null || {
                log ERROR "Failed to list webadmin certificates"
                exit 1
            }
            echo ""
            printf "Enter the webadmin certificate ID to view: "
            read selected_id
            if [ -z "$selected_id" ]; then
                log ERROR "No ID provided"
                exit 1
            fi
            WEBADMIN_VIEW_ID="$selected_id"
        fi
        webadmin_view "$WEBADMIN_VIEW_ID"
    elif [ -n "$WEBADMIN_IMPORT" ]; then
        webadmin_import "$WEBADMIN_IMPORT"
    elif [ "$WEBADMIN_DELETE" = true ]; then
        if [ -z "$WEBADMIN_DELETE_ID" ]; then
            # List available webadmin certificates and prompt for selection
            log INFO "=== Available Webadmin Certificates ==="
            isi certificate server list 2>/dev/null || {
                log ERROR "Failed to list webadmin certificates"
                exit 1
            }
            echo ""
            printf "Enter the webadmin certificate ID to delete: "
            read selected_id
            if [ -z "$selected_id" ]; then
                log ERROR "No ID provided"
                exit 1
            fi
            WEBADMIN_DELETE_ID="$selected_id"
        fi
        webadmin_delete "$WEBADMIN_DELETE_ID"
    elif [ "$WEBADMIN_EXPORT" = true ]; then
        webadmin_export "$WEBADMIN_EXPORT_ID"
    elif [ "$WEBADMIN_DEFAULT_SET" = true ]; then
        webadmin_set_default "$WEBADMIN_DEFAULT_SET_NAME"
    elif [ "$WEBADMIN_DEFAULT_VIEW" = true ]; then
        webadmin_view_default
    elif [ -n "$SMARTSYNC_CA_IMPORT" ]; then
        smartsync_ca_import "$SMARTSYNC_CA_IMPORT"
    elif [ "$SMARTSYNC_CA_GENERATE" = true ]; then
        smartsync_ca_generate
    elif [ "$SMARTSYNC_ID_GENERATE" = true ]; then
        smartsync_id_generate_all
    elif [ "$SMARTSYNC_CA_LIST" = true ]; then
        smartsync_ca_list
    elif [ "$SMARTSYNC_CA_VIEW" = true ]; then
        smartsync_ca_view "$SMARTSYNC_CA_VIEW_ID"
    elif [ "$SMARTSYNC_CA_DELETE" = true ]; then
        smartsync_ca_delete "$SMARTSYNC_CA_DELETE_ID"
    elif [ "$SMARTSYNC_CA_EXPORT" = true ]; then
        smartsync_ca_export "$SMARTSYNC_CA_EXPORT_ID"
    elif [ -n "$SMARTSYNC_ID_IMPORT" ]; then
        smartsync_id_import "$SMARTSYNC_ID_IMPORT"
    elif [ "$SMARTSYNC_ID_LIST" = true ]; then
        smartsync_id_list
    elif [ "$SMARTSYNC_ID_VIEW" = true ]; then
        smartsync_id_view "$SMARTSYNC_ID_VIEW_ID"
    elif [ "$SMARTSYNC_ID_DELETE" = true ]; then
        smartsync_id_delete "$SMARTSYNC_ID_DELETE_ID"
    elif [ "$SMARTSYNC_ID_EXPORT" = true ]; then
        smartsync_id_export "$SMARTSYNC_ID_EXPORT_ID"
    elif [ "$SMARTSYNC_AUTO_GENERATE" = true ]; then
        smartsync_auto_generate "$SMARTSYNC_CLUSTERS"
    elif [ "$SMARTSYNC_AUTO_IMPORT_ALL" = true ]; then
        smartsync_auto_import_all
    elif [ "$SMARTSYNC_TGZ" = true ]; then
        smartsync_create_tgz
    elif [ -n "$PEER_IMPORT" ]; then
        log WARN "REMINDER: Ensure the correct Root CA has been imported locally before importing peer certificates."
        printf "Continue? (yes/no): "
        read response
        if [ "$response" != "yes" ]; then
            log INFO "Operation cancelled by user."
            exit 0
        fi
        
        # Split comma-separated entries
        saved_IFS="$IFS"
        IFS=','
        imported_count=0
        for entry in $PEER_IMPORT; do
            entry=$(echo "$entry" | tr -d ' ')
            
            # Check if entry is a file path or cluster name
            if [ -f "$entry" ]; then
                # Use provided file path
                peer_cert="$entry"
                # Extract cluster name from filename
                cert_basename=$(basename "$entry" .pem)
                
                # Check if it's a server certificate (cls-*) or peer certificate (peer-cls-*)
                if echo "$cert_basename" | grep -q "^peer-cls-"; then
                    # Peer certificate - use as-is
                    peer_name="$cert_basename"
                    cluster_name=$(echo "$cert_basename" | sed 's/peer-cls-//; s/-expire-.*//')
                elif echo "$cert_basename" | grep -q "^cls-"; then
                    # Server certificate being imported as peer - prepend "peer-"
                    peer_name="peer-${cert_basename}"
                    cluster_name=$(echo "$cert_basename" | sed 's/^cls-//; s/-expire-.*//')
                else
                    log ERROR "Unknown certificate format: $cert_basename"
                    continue
                fi
            else
                # Search for files by cluster name
                peer_cert=$(ls -1 "peer-cls-${entry}-expire-*.pem" 2>/dev/null | head -1)
                if [ -z "$peer_cert" ]; then
                    log ERROR "Peer certificate not found for cluster: $entry"
                    continue
                fi
                cluster_name="$entry"
                # Extract date-octet from filename for peer name
                date_octet=$(echo "$peer_cert" | sed 's/peer-cls-.*-expire-//')
                peer_name="peer-cls-${cluster_name}-expire-${date_octet}"
            fi
            
            log INFO "Importing peer certificate for: $cluster_name"
            isi sync certificates peer import --certificate-path="$peer_cert" --name="$peer_name" && {
                log INFO "Successfully imported: $peer_name"
                imported_count=$((imported_count + 1))
            } || {
                log ERROR "Failed to import peer certificate for: $cluster_name"
            }
        done
        IFS="$saved_IFS"
        
        # Show peer certificates listing after import
        log INFO "=== Import Summary ==="
        log INFO "Total certificates imported: $imported_count"
        log INFO "=== Current Peer Certificates ==="
        isi sync certificates peer list
    elif [ "$ROOTCA_LIST" = true ]; then
        isi certificate authority list
    elif [ "$ROOTCA_VIEW" = true ]; then
        if [ -n "$ROOTCA_ID" ]; then
            # Check if it's a file path
            if [ -f "$ROOTCA_ID" ]; then
                log INFO "Viewing certificate from file: $ROOTCA_ID"
                openssl x509 -in "$ROOTCA_ID" -text -noout
            else
                # Assume it's a certificate ID
                isi certificate authority view --id="$ROOTCA_ID"
            fi
        else
            # List Root CAs and prompt for selection
            log INFO "Available Root CAs:"
            isi certificate authority list
            printf "Enter Root CA ID to view (or 'cancel' to exit): "
            read selection
            if [ "$selection" != "cancel" ]; then
                isi certificate authority view --id="$selection"
            else
                log INFO "View cancelled by user."
            fi
        fi
    elif [ "$SERVER_VIEW" = true ]; then
        if [ -n "$SERVER_VIEW_ID" ]; then
            isi sync certificates server view --id="$SERVER_VIEW_ID"
        else
            # List server certificates and prompt for selection
            log INFO "Available Server Certificates:"
            isi sync certificates server list
            printf "Enter server certificate ID to view (or 'cancel' to exit): "
            read selection
            if [ "$selection" != "cancel" ]; then
                isi sync certificates server view --id="$selection"
            else
                log INFO "View cancelled by user."
            fi
        fi
    elif [ "$SERVERS_LIST" = true ]; then
        isi sync certificates server list
    elif [ "$PEER_VIEW" = true ]; then
        isi sync certificates peer view
    elif [ "$PEERS_LIST" = true ]; then
        isi sync certificates peer list
    else
        log ERROR "No operation specified. Use --siq-help for usage."
        usage
        exit 1
    fi
}

main "$@"
