#!/usr/bin/env bash
# Create deliberately non-compliant, clearly named TEST resources so the dashboard has
# findings to show, or remove them again.
#
#   scripts/demo-findings.sh up      create the test resources and trigger a scan
#   scripts/demo-findings.sh down    delete everything this script created
#   scripts/demo-findings.sh status  list what currently exists
#
# Everything is named "auditor-demo-*" and tagged Purpose=auditor-demo. Run `down` when done.
# The auditor itself is read-only; these resources are created with YOUR profile.
set -u
export AWS_PAGER=""

PROFILE="${AWS_PROFILE:-devsecops}"
REGION="${AWS_REGION:-us-east-2}"
PREFIX="auditor-demo"
ACCOUNT="$(aws sts get-caller-identity --profile "$PROFILE" --query Account --output text 2>/dev/null)"
aws_() { aws --profile "$PROFILE" --region "$REGION" "$@"; }

# The demo bucket is found by name prefix. Its name has a random suffix rather than the
# account ID, so screenshots of the dashboard do not reveal the account.
find_bucket() {
  aws_ s3api list-buckets --query "Buckets[?starts_with(Name, '${PREFIX}-open-')].Name | [0]" \
    --output text 2>/dev/null | sed 's/^None$//'
}

default_vpc() {
  aws_ ec2 describe-vpcs --filters Name=isDefault,Values=true --query 'Vpcs[0].VpcId' --output text
}

sg_id() {
  aws_ ec2 describe-security-groups --filters "Name=group-name,Values=$1" \
    --query 'SecurityGroups[0].GroupId' --output text 2>/dev/null | sed 's/^None$//'
}

make_sg() { # name, description, port...
  local name="$1" desc="$2"; shift 2
  local id; id="$(sg_id "$name")"
  if [ -n "$id" ]; then echo "exists: $name ($id)"; return; fi
  id="$(aws_ ec2 create-security-group --group-name "$name" --description "$desc" --vpc-id "$(default_vpc)" \
        --tag-specifications "ResourceType=security-group,Tags=[{Key=Purpose,Value=auditor-demo}]" \
        --query GroupId --output text)" || { echo "could not create $name"; return; }
  for port in "$@"; do
    aws_ ec2 authorize-security-group-ingress --group-id "$id" --protocol tcp --port "$port" --cidr 0.0.0.0/0 >/dev/null \
      && echo "opened $port to 0.0.0.0/0 on $name ($id)"
  done
}

up() {
  echo "account $ACCOUNT, region $REGION"

  make_sg "${PREFIX}-ssh-open"      "auditor demo: SSH open to the world"        22
  make_sg "${PREFIX}-rdp-open"      "auditor demo: RDP open to the world"        3389
  make_sg "${PREFIX}-database-open" "auditor demo: MySQL and PostgreSQL open"    3306 5432

  # IPv6 exposure
  local v6; v6="$(sg_id "${PREFIX}-ssh-ipv6-open")"
  if [ -z "$v6" ]; then
    v6="$(aws_ ec2 create-security-group --group-name "${PREFIX}-ssh-ipv6-open" --description "auditor demo: SSH open on IPv6" \
          --vpc-id "$(default_vpc)" --tag-specifications "ResourceType=security-group,Tags=[{Key=Purpose,Value=auditor-demo}]" \
          --query GroupId --output text)" &&
    aws_ ec2 authorize-security-group-ingress --group-id "$v6" \
      --ip-permissions 'IpProtocol=tcp,FromPort=22,ToPort=22,Ipv6Ranges=[{CidrIpv6=::/0}]' >/dev/null &&
    echo "opened 22 to ::/0 on ${PREFIX}-ssh-ipv6-open ($v6)"
  fi

  # S3 bucket with the Public Access Block removed
  BUCKET="$(find_bucket)"
  if [ -n "$BUCKET" ]; then
    echo "exists: bucket $BUCKET"
  else
    BUCKET="${PREFIX}-open-$(openssl rand -hex 4)"
    aws_ s3api create-bucket --bucket "$BUCKET" --create-bucket-configuration "LocationConstraint=$REGION" >/dev/null \
      && aws_ s3api put-bucket-tagging --bucket "$BUCKET" --tagging 'TagSet=[{Key=Purpose,Value=auditor-demo}]' \
      && echo "created bucket $BUCKET"
  fi
  # No bucket policy or ACL is added, so nothing is actually public; the check looks at the setting.
  aws_ s3api delete-public-access-block --bucket "$BUCKET" 2>/dev/null && echo "removed Public Access Block on $BUCKET"

  echo "done. Trigger a scan on the dashboard (or wait for the next scheduled one)."
}

down() {
  for name in "${PREFIX}-ssh-open" "${PREFIX}-rdp-open" "${PREFIX}-database-open" "${PREFIX}-ssh-ipv6-open"; do
    id="$(sg_id "$name")"
    [ -n "$id" ] && aws_ ec2 delete-security-group --group-id "$id" && echo "deleted $name ($id)"
  done
  BUCKET="$(find_bucket)"
  if [ -n "$BUCKET" ]; then
    aws_ s3api delete-bucket --bucket "$BUCKET" && echo "deleted bucket $BUCKET"
  fi
  echo "cleanup finished"
}

status() {
  echo "security groups:"
  aws_ ec2 describe-security-groups --filters "Name=tag:Purpose,Values=auditor-demo" \
    --query 'SecurityGroups[].[GroupId,GroupName]' --output text
  echo "bucket:"
  find_bucket
  return 0
}

case "${1:-}" in
  up) up ;;
  down) down ;;
  status) status ;;
  *) echo "usage: $0 up|down|status"; exit 2 ;;
esac
