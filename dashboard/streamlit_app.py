"""
Streamlit Dashboard for Adaptive Firewall System
Real-time monitoring of threats, alerts, and firewall actions.
"""
import streamlit as st
import plotly.express as px
import plotly.graph_objects as go
import pandas as pd
import requests
from datetime import datetime, timedelta
from typing import Dict, List

# Configuration
API_BASE_URL = st.sidebar.text_input("API URL", value="http://localhost:8000")

st.set_page_config(
    page_title="Adaptive Firewall Dashboard",
    page_icon="🛡️",
    layout="wide"
)

st.title("🛡️ Adaptive Firewall Dashboard")
st.markdown("Real-time threat monitoring and firewall management for healthcare cloud systems")

# Helper functions
@st.cache_data(ttl=10)  # Cache for 10 seconds
def fetch_threats():
    """Fetch threats from API."""
    try:
        response = requests.get(f"{API_BASE_URL}/api/v1/threats?limit=100")
        if response.status_code == 200:
            return response.json()
        return []
    except Exception as e:
        st.error(f"Error fetching threats: {e}")
        return []

@st.cache_data(ttl=10)
def fetch_stats():
    """Fetch system statistics."""
    try:
        response = requests.get(f"{API_BASE_URL}/api/v1/monitoring/stats")
        if response.status_code == 200:
            return response.json()
        return {}
    except Exception as e:
        st.error(f"Error fetching stats: {e}")
        return {}

@st.cache_data(ttl=10)
def fetch_alerts():
    """Fetch recent alerts."""
    try:
        response = requests.get(f"{API_BASE_URL}/api/v1/monitoring/alerts?limit=50")
        if response.status_code == 200:
            return response.json()
        return []
    except Exception as e:
        st.error(f"Error fetching alerts: {e}")
        return []

@st.cache_data(ttl=10)
def fetch_firewall_rules():
    """Fetch firewall rules."""
    try:
        response = requests.get(f"{API_BASE_URL}/api/v1/firewall/rules")
        if response.status_code == 200:
            return response.json()
        return []
    except Exception as e:
        st.error(f"Error fetching firewall rules: {e}")
        return []

# Sidebar
st.sidebar.header("Navigation")
page = st.sidebar.selectbox(
    "Select Page",
    ["Overview", "Threats", "Firewall Rules", "Alerts", "Performance Metrics"]
)

# Auto-refresh
auto_refresh = st.sidebar.checkbox("Auto-refresh (10s)", value=True)
if auto_refresh:
    import time
    time.sleep(10)
    st.rerun()

# Main content
if page == "Overview":
    st.header("System Overview")
    
    # Fetch data
    stats = fetch_stats()
    threats = fetch_threats()
    alerts = fetch_alerts()
    
    # Key metrics
    col1, col2, col3, col4 = st.columns(4)
    
    with col1:
        st.metric("Total Threats", stats.get('total_threats', 0))
    
    with col2:
        st.metric("Blocked Threats", stats.get('blocked_threats', 0))
    
    with col3:
        st.metric("Active Rules", stats.get('active_rules', 0))
    
    with col4:
        st.metric("Recent Alerts (24h)", stats.get('recent_alerts', 0))
    
    st.divider()
    
    # Performance metrics
    col1, col2, col3 = st.columns(3)
    
    with col1:
        accuracy = stats.get('detection_accuracy', 0)
        if accuracy:
            st.metric("Detection Accuracy", f"{accuracy:.1%}")
        else:
            st.metric("Detection Accuracy", "N/A")
    
    with col2:
        response_time = stats.get('avg_response_time_ms', 0)
        if response_time:
            st.metric("Avg Response Time", f"{response_time:.0f} ms")
        else:
            st.metric("Avg Response Time", "N/A")
    
    with col3:
        risk_reduction = stats.get('risk_reduction_percent', 0)
        if risk_reduction:
            st.metric("Risk Reduction", f"{risk_reduction:.1f}%")
        else:
            st.metric("Risk Reduction", "N/A")
    
    st.divider()
    
    # Threat level distribution
    if threats:
        df_threats = pd.DataFrame(threats)
        
        col1, col2 = st.columns(2)
        
        with col1:
            st.subheader("Threat Level Distribution")
            threat_counts = df_threats['threat_level'].value_counts()
            fig_pie = px.pie(
                values=threat_counts.values,
                names=threat_counts.index,
                color_discrete_map={'HIGH': 'red', 'MEDIUM': 'orange', 'LOW': 'yellow'}
            )
            st.plotly_chart(fig_pie, use_container_width=True)
        
        with col2:
            st.subheader("Threats Over Time")
            df_threats['detected_at'] = pd.to_datetime(df_threats['detected_at'])
            df_threats['date'] = df_threats['detected_at'].dt.date
            daily_threats = df_threats.groupby('date').size().reset_index(name='count')
            fig_line = px.line(daily_threats, x='date', y='count', title='Daily Threat Count')
            st.plotly_chart(fig_line, use_container_width=True)

elif page == "Threats":
    st.header("Detected Threats")
    
    threats = fetch_threats()
    
    if threats:
        df = pd.DataFrame(threats)
        
        # Filters
        col1, col2, col3 = st.columns(3)
        with col1:
            threat_level = st.selectbox("Filter by Threat Level", ["All"] + list(df['threat_level'].unique()))
        with col2:
            blocked_filter = st.selectbox("Blocked Status", ["All", "Blocked", "Not Blocked"])
        with col3:
            sort_by = st.selectbox("Sort by", ["Most Recent", "Highest Score", "Lowest Score"])
        
        # Apply filters
        filtered_df = df.copy()
        if threat_level != "All":
            filtered_df = filtered_df[filtered_df['threat_level'] == threat_level]
        if blocked_filter == "Blocked":
            filtered_df = filtered_df[filtered_df['is_blocked'] == True]
        elif blocked_filter == "Not Blocked":
            filtered_df = filtered_df[filtered_df['is_blocked'] == False]
        
        # Sort
        if sort_by == "Most Recent":
            filtered_df = filtered_df.sort_values('detected_at', ascending=False)
        elif sort_by == "Highest Score":
            filtered_df = filtered_df.sort_values('threat_score', ascending=False)
        else:
            filtered_df = filtered_df.sort_values('threat_score', ascending=True)
        
        # Display table
        st.dataframe(
            filtered_df[['src_ip', 'dst_ip', 'dst_port', 'protocol', 'threat_score', 'threat_level', 'is_blocked', 'detected_at']],
            use_container_width=True
        )
        
        # Threat score distribution
        st.subheader("Threat Score Distribution")
        fig_hist = px.histogram(df, x='threat_score', nbins=20, title='Distribution of Threat Scores')
        st.plotly_chart(fig_hist, use_container_width=True)
    else:
        st.info("No threats detected yet.")

elif page == "Firewall Rules":
    st.header("Firewall Rules Management")
    
    rules = fetch_firewall_rules()
    
    col1, col2 = st.columns([2, 1])
    
    with col1:
        if rules:
            df_rules = pd.DataFrame(rules)
            st.dataframe(
                df_rules[['ip_address', 'port', 'protocol', 'action', 'reason', 'created_at', 'expires_at', 'is_active']],
                use_container_width=True
            )
        else:
            st.info("No active firewall rules.")
    
    with col2:
        st.subheader("Manual Block")
        block_ip = st.text_input("IP Address to Block")
        block_port = st.number_input("Port (optional)", min_value=0, max_value=65535, value=0, step=1)
        block_reason = st.text_area("Reason", value="Manual block from dashboard")
        
        if st.button("Block IP"):
            if block_ip:
                try:
                    payload = {
                        "ip_address": block_ip,
                        "port": block_port if block_port > 0 else None,
                        "protocol": "tcp",
                        "reason": block_reason
                    }
                    response = requests.post(f"{API_BASE_URL}/api/v1/firewall/block", json=payload)
                    if response.status_code == 200:
                        st.success(f"IP {block_ip} blocked successfully!")
                        st.rerun()
                    else:
                        st.error(f"Error: {response.text}")
                except Exception as e:
                    st.error(f"Error blocking IP: {e}")
            else:
                st.warning("Please enter an IP address")

elif page == "Alerts":
    st.header("System Alerts")
    
    alerts = fetch_alerts()
    
    if alerts:
        df_alerts = pd.DataFrame(alerts)
        
        # Filter unread
        show_unread = st.checkbox("Show only unread alerts", value=True)
        if show_unread:
            df_alerts = df_alerts[df_alerts['is_read'] == False]
        
        # Display alerts
        for alert in df_alerts.to_dict('records'):
            severity_color = {
                'CRITICAL': '🔴',
                'WARNING': '🟠',
                'INFO': '🔵'
            }
            icon = severity_color.get(alert['severity'], '⚪')
            
            with st.expander(f"{icon} {alert['alert_type']} - {alert['message']} ({alert['created_at']})"):
                st.write(f"**Severity:** {alert['severity']}")
                st.write(f"**Type:** {alert['alert_type']}")
                st.write(f"**Message:** {alert['message']}")
                if alert.get('metadata'):
                    st.json(alert['metadata'])
    else:
        st.info("No alerts.")

elif page == "Performance Metrics":
    st.header("Performance Metrics")
    
    stats = fetch_stats()
    
    # Metrics cards
    col1, col2, col3 = st.columns(3)
    
    with col1:
        st.metric("Detection Accuracy", f"{stats.get('detection_accuracy', 0):.1%}" if stats.get('detection_accuracy') else "N/A")
    
    with col2:
        response_time = stats.get('avg_response_time_ms', 0)
        st.metric("Avg Response Time", f"{response_time:.0f} ms" if response_time else "N/A")
    
    with col3:
        risk_reduction = stats.get('risk_reduction_percent', 0)
        st.metric("Risk Reduction", f"{risk_reduction:.1f}%" if risk_reduction else "N/A")
    
    st.divider()
    
    # Performance visualization
    st.subheader("System Performance")
    
    # Fetch metrics over time
    try:
        response = requests.get(f"{API_BASE_URL}/api/v1/monitoring/metrics?hours=168")
        if response.status_code == 200:
            metrics = response.json()
            if metrics:
                df_metrics = pd.DataFrame(metrics)
                df_metrics['timestamp'] = pd.to_datetime(df_metrics['timestamp'])
                
                # Group by metric type
                for metric_type in df_metrics['metric_type'].unique():
                    df_type = df_metrics[df_metrics['metric_type'] == metric_type]
                    fig = px.line(df_type, x='timestamp', y='metric_value', title=f"{metric_type} Over Time")
                    st.plotly_chart(fig, use_container_width=True)
    except Exception as e:
        st.warning(f"Could not fetch metrics: {e}")

# Footer
st.divider()
st.markdown("**Adaptive Firewall System** | Healthcare Cloud Security")

