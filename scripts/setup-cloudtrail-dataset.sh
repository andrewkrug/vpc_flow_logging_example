#!/bin/bash
set -euo pipefail

# CloudTrail Public Dataset Setup Script
# Copies the public flaws.cloud CloudTrail dataset into your own S3 bucket and
# creates an Athena database and table so you can query it with SQL.
#
# Dataset: real CloudTrail logs from flaws.cloud, published by Scott Piper of Summit Route:
#   https://summitroute.com/blog/2020/10/09/public_dataset_of_cloudtrail_logs_from_flaws_cloud/
#
# By default the logs are copied server-side (S3 to S3) from a course mirror in us-west-2,
# so nothing is downloaded to your machine and it works in AWS CloudShell. The mirror is
# requester pays: the copy is billed to your account (a few cents at most).

# Color output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m' # No Color

# Default values
DATABASE_NAME="${DATABASE_NAME:-cloudtrail_demo}"
TABLE_NAME="${TABLE_NAME:-cloudtrail_logs}"
REGION="${REGION:-us-west-2}"
BUCKET_NAME="${BUCKET_NAME:-}"
RESULTS_BUCKET="${RESULTS_BUCKET:-}"
PREFIX="${PREFIX:-cloudtrail-demo/flaws/}"
SOURCE_URI="${SOURCE_URI:-s3://securing-the-cloud-lab-datasets-us-west-2/flaws-cloudtrail/}"
DATASET_URL="https://summitroute.com/downloads/flaws_cloudtrail_logs.tar"

# Function to print colored output
print_info() {
    echo -e "${GREEN}[INFO]${NC} $1"
}

print_warn() {
    echo -e "${YELLOW}[WARN]${NC} $1"
}

print_error() {
    echo -e "${RED}[ERROR]${NC} $1" >&2
}

print_step() {
    echo -e "${BLUE}[STEP]${NC} $1"
}

# Function to show usage
usage() {
    cat << EOF
Usage: $0 [OPTIONS]

Copy the public flaws.cloud CloudTrail dataset into your S3 bucket and set it up for Athena.

Required Environment Variables or Options:
  BUCKET_NAME or --bucket         Your S3 bucket for the logs (must already exist)

Optional Environment Variables or Options:
  DATABASE_NAME or --database     Athena database name (default: cloudtrail_demo)
  TABLE_NAME or --table           Athena table name (default: cloudtrail_logs)
  REGION or --region              AWS region (default: us-west-2, where the dataset lives)
  PREFIX or --prefix              Folder in your bucket for the logs (default: cloudtrail-demo/flaws/)
  RESULTS_BUCKET or --results     S3 bucket for Athena query results (default: same as BUCKET_NAME)
  --download                      Download the tar from Summit Route into /tmp and upload it,
                                  instead of the server-side copy (~250 MB download; needs
                                  ~500 MB of free space in /tmp)
  --skip-copy                     Don't copy any logs (they are already in s3://BUCKET/PREFIX)

Examples:
  # Basic setup (works in AWS CloudShell)
  $0 --bucket my-security-analysis-bucket

  # Custom database and table names
  $0 --bucket my-bucket --database security_logs --table ct_logs

  # Download from Summit Route instead of the S3 copy
  $0 --bucket my-bucket --download

Dataset Information:
  Source: Scott Piper / Summit Route
          https://summitroute.com/blog/2020/10/09/public_dataset_of_cloudtrail_logs_from_flaws_cloud/
  Size: 20 files, ~250 MB compressed, ~1.9 million CloudTrail events
  Account: flaws.cloud (811596193553)
  Date Range: February 2017 to October 2020
  Use Case: Training, testing, and learning CloudTrail analysis

Cleanup:
  DROP TABLE / DROP DATABASE in Athena, then:
  aws s3 rm s3://BUCKET/PREFIX --recursive
  aws s3 rm s3://RESULTS_BUCKET/athena-results/ --recursive

EOF
    exit 1
}

# Parse command line arguments
USE_DOWNLOAD=false
SKIP_COPY=false

while [[ $# -gt 0 ]]; do
    case $1 in
        --bucket)
            BUCKET_NAME="$2"
            shift 2
            ;;
        --database)
            DATABASE_NAME="$2"
            shift 2
            ;;
        --table)
            TABLE_NAME="$2"
            shift 2
            ;;
        --region)
            REGION="$2"
            shift 2
            ;;
        --prefix)
            PREFIX="$2"
            shift 2
            ;;
        --results)
            RESULTS_BUCKET="$2"
            shift 2
            ;;
        --download)
            USE_DOWNLOAD=true
            shift
            ;;
        --skip-copy)
            SKIP_COPY=true
            shift
            ;;
        -h|--help)
            usage
            ;;
        *)
            print_error "Unknown option: $1"
            usage
            ;;
    esac
done

# Validate required parameters
if [ -z "$BUCKET_NAME" ]; then
    print_error "BUCKET_NAME is required"
    usage
fi

# Athena database and table names: letters, numbers and underscores only
for NAME in "$DATABASE_NAME" "$TABLE_NAME"; do
    if ! [[ "$NAME" =~ ^[A-Za-z0-9_]+$ ]]; then
        print_error "Invalid Athena name '$NAME': use only letters, numbers and underscores (no hyphens)"
        exit 1
    fi
done

# Normalise the prefix to "folder/" with no leading slash
PREFIX="${PREFIX#/}"
[[ "$PREFIX" == */ ]] || PREFIX="$PREFIX/"

# Set results bucket if not specified
if [ -z "$RESULTS_BUCKET" ]; then
    RESULTS_BUCKET="$BUCKET_NAME"
fi

DATA_LOCATION="s3://$BUCKET_NAME/$PREFIX"
RESULTS_LOCATION="s3://$RESULTS_BUCKET/athena-results/"

print_info "CloudTrail Public Dataset Setup"
print_info "Dataset: flaws.cloud CloudTrail logs (Scott Piper / Summit Route)"
print_info "Configuration:"
print_info "  Logs go to:    $DATA_LOCATION"
print_info "  Region:        $REGION"
print_info "  Database:      $DATABASE_NAME"
print_info "  Table:         $TABLE_NAME"
print_info "  Query results: $RESULTS_LOCATION"

# Check if AWS CLI is installed
if ! command -v aws &> /dev/null; then
    print_error "AWS CLI is not installed. Please install it first."
    exit 1
fi

# Check AWS credentials
if ! aws sts get-caller-identity --region "$REGION" &> /dev/null; then
    print_error "AWS credentials not configured or invalid"
    exit 1
fi

# Verify bucket exists and is reachable
if ! aws s3api head-bucket --bucket "$BUCKET_NAME" --region "$REGION" &> /dev/null; then
    print_error "S3 bucket '$BUCKET_NAME' does not exist or is not accessible"
    print_error "Create it first:  aws s3 mb s3://$BUCKET_NAME --region $REGION"
    exit 1
fi

if [ "$REGION" != "us-west-2" ]; then
    print_warn "Region is $REGION. The dataset lives in us-west-2; the copy still works but"
    print_warn "crosses regions (slower, small data transfer charge). Your bucket must be in $REGION."
fi

# Runs one Athena query, waits for it to finish, and prints its execution ID.
# Exits with the error message from Athena if the query fails.
run_query() {
    local SQL="$1"
    local QID STATE REASON
    if ! QID=$(aws athena start-query-execution \
        --query-string "$SQL" \
        --result-configuration "OutputLocation=$RESULTS_LOCATION" \
        --region "$REGION" \
        --query 'QueryExecutionId' \
        --output text) || [ -z "$QID" ]; then
        print_error "Athena rejected the query (see the error above)"
        print_error "Query was: $SQL"
        exit 1
    fi
    while true; do
        if ! STATE=$(aws athena get-query-execution \
            --query-execution-id "$QID" \
            --region "$REGION" \
            --query 'QueryExecution.Status.State' \
            --output text); then
            print_error "Could not get the status of Athena query $QID"
            exit 1
        fi
        case "$STATE" in
            SUCCEEDED)
                echo "$QID"
                return 0
                ;;
            FAILED|CANCELLED)
                REASON=$(aws athena get-query-execution \
                    --query-execution-id "$QID" \
                    --region "$REGION" \
                    --query 'QueryExecution.Status.StateChangeReason' \
                    --output text)
                print_error "Athena query $STATE: $REASON"
                print_error "Query was: $SQL"
                exit 1
                ;;
        esac
        sleep 2
    done
}

# Step 1: Copy the logs into your bucket
if [ "$SKIP_COPY" = true ]; then
    print_step "Step 1: Skipping copy (using logs already in $DATA_LOCATION)"
elif [ "$USE_DOWNLOAD" = true ]; then
    print_step "Step 1: Downloading the dataset from Summit Route and uploading it"
    if ! command -v curl &> /dev/null; then
        print_error "curl is not installed. Install it, or run without --download."
        exit 1
    fi
    WORK_DIR=$(mktemp -d /tmp/flaws-cloudtrail.XXXXXX)
    trap 'rm -f "$WORK_DIR"/*.tar "$WORK_DIR"/*.json.gz; rmdir "$WORK_DIR" 2>/dev/null || true' EXIT
    print_info "Downloading $DATASET_URL (~250 MB, this may take a few minutes)"
    curl -fL --progress-bar -o "$WORK_DIR/flaws_cloudtrail_logs.tar" "$DATASET_URL"
    # Unpack one file at a time so only one compressed file sits next to the tar
    for MEMBER in $(tar -tf "$WORK_DIR/flaws_cloudtrail_logs.tar" | grep '\.json\.gz$'); do
        FILE=$(basename "$MEMBER")
        tar -xOf "$WORK_DIR/flaws_cloudtrail_logs.tar" "$MEMBER" > "$WORK_DIR/$FILE"
        aws s3 cp "$WORK_DIR/$FILE" "$DATA_LOCATION$FILE" \
            --region "$REGION" --only-show-errors
        rm -f "$WORK_DIR/$FILE"
        print_info "  Uploaded $FILE"
    done
else
    # --copy-props none: the dataset bucket only grants s3:GetObject, so don't try to copy tags
    print_step "Step 1: Copying the logs server-side into your bucket"
    print_info "From: $SOURCE_URI (requester pays)"
    aws s3 cp "$SOURCE_URI" "$DATA_LOCATION" \
        --recursive \
        --request-payer requester \
        --copy-props none \
        --exclude '*' \
        --include '*.json.gz' \
        --source-region us-west-2 \
        --region "$REGION" \
        --only-show-errors
fi

LOG_COUNT=$(aws s3 ls "$DATA_LOCATION" --region "$REGION" | grep -c '\.json\.gz$' || true)
if [ "$LOG_COUNT" -eq 0 ]; then
    print_error "No .json.gz files found in $DATA_LOCATION"
    exit 1
fi
print_info "Found $LOG_COUNT log files in $DATA_LOCATION (expected 20)"

# Step 2: Create Athena database
print_step "Step 2: Creating Athena database '$DATABASE_NAME'"
run_query "CREATE DATABASE IF NOT EXISTS $DATABASE_NAME COMMENT 'flaws.cloud CloudTrail dataset (Scott Piper / Summit Route)'" > /dev/null
print_info "Database ready"

# Step 3: Create the CloudTrail table
# The dataset is 20 flat files, not the AWSLogs/<account>/CloudTrail/<region>/yyyy/mm/dd
# layout CloudTrail writes, so the table is unpartitioned and reads every file in the folder.
# CloudTrailInputFormat unpacks the {"Records": [...]} wrapper into one row per event.
print_step "Step 3: Creating table '$DATABASE_NAME.$TABLE_NAME'"
TABLE_SQL=$(cat << EOF
CREATE EXTERNAL TABLE IF NOT EXISTS $DATABASE_NAME.$TABLE_NAME (
  eventversion STRING,
  useridentity STRUCT<
    type:STRING,
    principalid:STRING,
    arn:STRING,
    accountid:STRING,
    invokedby:STRING,
    accesskeyid:STRING,
    username:STRING,
    sessioncontext:STRUCT<
      attributes:STRUCT<
        mfaauthenticated:STRING,
        creationdate:STRING>,
      sessionissuer:STRUCT<
        type:STRING,
        principalid:STRING,
        arn:STRING,
        accountid:STRING,
        username:STRING>>>,
  eventtime STRING,
  eventsource STRING,
  eventname STRING,
  awsregion STRING,
  sourceipaddress STRING,
  useragent STRING,
  errorcode STRING,
  errormessage STRING,
  requestparameters STRING,
  responseelements STRING,
  additionaleventdata STRING,
  requestid STRING,
  eventid STRING,
  resources ARRAY<STRUCT<
    arn:STRING,
    accountid:STRING,
    type:STRING>>,
  eventtype STRING,
  apiversion STRING,
  readonly STRING,
  recipientaccountid STRING,
  serviceeventdetails STRING,
  sharedeventid STRING,
  vpcendpointid STRING
)
COMMENT 'flaws.cloud CloudTrail logs, courtesy of Scott Piper / Summit Route'
ROW FORMAT SERDE 'org.apache.hive.hcatalog.data.JsonSerDe'
STORED AS INPUTFORMAT 'com.amazon.emr.cloudtrail.CloudTrailInputFormat'
OUTPUTFORMAT 'org.apache.hadoop.hive.ql.io.HiveIgnoreKeyTextOutputFormat'
LOCATION '$DATA_LOCATION'
EOF
)
run_query "$TABLE_SQL" > /dev/null
print_info "Table created"

# Step 4: Run a test query
print_step "Step 4: Running a test query (top 10 event names)"
TEST_QUERY_ID=$(run_query "SELECT eventname, COUNT(*) AS event_count FROM $DATABASE_NAME.$TABLE_NAME GROUP BY eventname ORDER BY event_count DESC LIMIT 10")
aws athena get-query-results \
    --query-execution-id "$TEST_QUERY_ID" \
    --region "$REGION" \
    --query 'ResultSet.Rows[*].Data[*].VarCharValue' \
    --output table

# Print summary
print_info ""
print_info "============================================="
print_info "CloudTrail Dataset Setup Complete!"
print_info "============================================="
print_info ""
print_info "Dataset: flaws.cloud CloudTrail logs, published by Scott Piper (Summit Route)"
print_info "  ~1.9 million events, February 2017 to October 2020, account 811596193553"
print_info ""
print_info "Athena:"
print_info "  Table:         ${DATABASE_NAME}.${TABLE_NAME}"
print_info "  Data:          $DATA_LOCATION"
print_info "  Query results: $RESULTS_LOCATION"
print_info ""
print_info "Next steps:"
print_info "1. Open the Athena console: https://console.aws.amazon.com/athena/home?region=$REGION"
print_info "2. If Athena asks for a query result location, set it to $RESULTS_LOCATION"
print_info "3. Pick database $DATABASE_NAME and try:"
print_info ""
print_info "   SELECT eventname, errorcode, COUNT(*) AS count"
print_info "   FROM ${DATABASE_NAME}.${TABLE_NAME}"
print_info "   WHERE errorcode IS NOT NULL"
print_info "   GROUP BY eventname, errorcode"
print_info "   ORDER BY count DESC"
print_info "   LIMIT 20;"
print_info ""
print_info "   (Each query over the whole table scans ~250 MB, about \$0.001.)"
print_info ""
print_info "Cleanup when you are done:"
print_info "   aws athena start-query-execution --region $REGION --result-configuration OutputLocation=$RESULTS_LOCATION \\"
print_info "     --query-string 'DROP DATABASE IF EXISTS $DATABASE_NAME CASCADE'"
print_info "   aws s3 rm $DATA_LOCATION --recursive"
print_info "   aws s3 rm $RESULTS_LOCATION --recursive"
print_info ""
print_info "Blog post: https://summitroute.com/blog/2020/10/09/public_dataset_of_cloudtrail_logs_from_flaws_cloud/"
print_info ""
