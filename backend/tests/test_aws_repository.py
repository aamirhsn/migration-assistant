"""Exercises the DynamoDB/S3 repository against moto with the same schema as infra/template.yaml."""

import boto3
import pytest

moto = pytest.importorskip("moto")


@pytest.fixture()
def aws_repo(monkeypatch):
    monkeypatch.setenv("AWS_DEFAULT_REGION", "eu-west-2")
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "testing")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "testing")
    with moto.mock_aws():
        ddb = boto3.client("dynamodb", region_name="eu-west-2")
        ddb.create_table(TableName="servers", BillingMode="PAY_PER_REQUEST", AttributeDefinitions=[{"AttributeName": "server_id", "AttributeType": "S"}], KeySchema=[{"AttributeName": "server_id", "KeyType": "HASH"}])
        ddb.create_table(
            TableName="records",
            BillingMode="PAY_PER_REQUEST",
            AttributeDefinitions=[{"AttributeName": n, "AttributeType": "S"} for n in ("kind", "record_id", "server_id", "sort_key")],
            KeySchema=[{"AttributeName": "kind", "KeyType": "HASH"}, {"AttributeName": "record_id", "KeyType": "RANGE"}],
            GlobalSecondaryIndexes=[{"IndexName": "by_server", "KeySchema": [{"AttributeName": "server_id", "KeyType": "HASH"}, {"AttributeName": "sort_key", "KeyType": "RANGE"}], "Projection": {"ProjectionType": "ALL"}}],
        )
        boto3.client("s3", region_name="eu-west-2").create_bucket(Bucket="snapshots", CreateBucketConfiguration={"LocationConstraint": "eu-west-2"})
        from assurance.storage.aws import AwsRepository

        yield AwsRepository("servers", "records", "snapshots", "eu-west-2")


def test_full_flow_on_aws_repository(aws_repo, tmp_path):
    from assurance.config import Settings
    from assurance.demo import seed
    from assurance.platform import Platform

    p = Platform(Settings(data_dir=tmp_path))
    p.repo = aws_repo
    p.kb.repo = aws_repo
    p.troubleshooter.repo = aws_repo
    p.remediation.repo = aws_repo
    p.remediation.executor.repo = aws_repo
    seed(p)
    assert len(p.list_servers()) == 8
    profile = p.server_profile("app-payroll01")
    assert profile["comparison"].status.value == "failed"
    assert {s["role"] for s in profile["snapshots"]} == {"source", "target"}
    result = p.troubleshoot("app-payroll01")
    assert result.root_causes
