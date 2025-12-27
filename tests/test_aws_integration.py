"""
Tests for AWS integration components.
Note: These tests require AWS credentials and may incur costs.
"""
import pytest
from aws_integration.security_groups import SecurityGroupManager
from aws_integration.vpc_flow_logs import VPCFlowLogsReader

@pytest.mark.skip(reason="Requires AWS credentials")
def test_security_group_manager():
    """Test security group manager."""
    manager = SecurityGroupManager()
    rules = manager.get_security_group_rules()
    assert isinstance(rules, list)

@pytest.mark.skip(reason="Requires AWS credentials")
def test_vpc_flow_logs_reader():
    """Test VPC Flow Logs reader."""
    reader = VPCFlowLogsReader()
    
    # Test parsing
    log_line = "2 123456789012 eni-abc123 10.0.0.1 10.0.0.2 54321 443 6 10 2000 1000000000 1000000005 ACCEPT OK"
    parsed = reader.parse_flow_log_entry(log_line)
    
    assert parsed is not None
    assert parsed['src_ip'] == '10.0.0.1'
    assert parsed['dst_ip'] == '10.0.0.2'
    assert parsed['dst_port'] == 443

