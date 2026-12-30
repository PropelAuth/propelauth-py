from datetime import date
from typing import Optional
import requests
import httpx

from propelauth_py.types.user_insights import (
    ChartData,
    ChartMetric,
    ChartMetricCadence,
    ChartDataPoint,
    UserReportIntervalType,
    OrgReportIntervalType,
    UserReportType,
    UserReportRecord,
    UserReport,
    OrgReportType,
    OrgReportRecord,
    OrgReport,
)

from propelauth_py.api import (
    _ApiKeyAuth,
    _format_params,
    _is_valid_path_segment_name,
    BACKEND_API_BASE_URL,
    _auth_hostname_header,
    _get_async_headers
)
from propelauth_py.errors import (
    BadRequestException,
    RateLimitedException,
)

BASE_ENDPOINT_URL = f"{BACKEND_API_BASE_URL}/api/backend/v1"

def _fetch_user_report(
        auth_hostname,
        integration_api_key,
        report_key: UserReportType,
        report_interval: Optional[UserReportIntervalType],
        page_size: Optional[int],
        page_number: Optional[int],
    ) -> UserReport:
    if not _is_valid_path_segment_name(report_key.value):
        raise ValueError("report_key is not a valid report type")

    url = BASE_ENDPOINT_URL + "/user_report/" + report_key.value
    params = {
        "page_size": page_size,
        "page_number": page_number,
        "report_interval": report_interval.value if report_interval else None,
    }
    response = requests.get(
        url,
        params=_format_params(params),
        auth=_ApiKeyAuth(integration_api_key),
        headers=_auth_hostname_header(auth_hostname),
    )

    if response.status_code == 401:
        raise ValueError("integration_api_key is incorrect")
    elif response.status_code == 429:
        raise RateLimitedException(response.text)
    elif response.status_code == 400:
        raise BadRequestException(response.json())
    elif not response.ok:
        raise RuntimeError("Unknown error when fetching user reports")

    json_response = response.json()
    
    user_report_records = [
        UserReportRecord(
            id=report_record.get("id"),
            report_id=report_record.get("report_id"),
            user_id=report_record.get("user_id"),
            email=report_record.get("email"),
            username=report_record.get("username"),
            first_name=report_record.get("first_name"),
            last_name=report_record.get("last_name"),
            last_active_at=report_record.get("last_active_at"),
            user_created_at=report_record.get("user_created_at"),
            org_data=report_record.get("org_data"),
            extra_properties=report_record.get("extra_properties"),
        )
        for report_record in json_response.get("user_reports")
    ]
    
    return UserReport(
        user_reports=user_report_records,
        current_page=json_response.get("current_page"),
        page_size=json_response.get("page_size"),
        has_more_results=json_response.get("has_more_results"),
        total_count=json_response.get("total_count"),
        report_time=json_response.get("report_time"),
    )

async def _fetch_user_report_async(
    httpx_client: httpx.AsyncClient,
    auth_hostname,
    integration_api_key,
    report_key: UserReportType,
    report_interval: Optional[UserReportIntervalType],
    page_size: Optional[int],
    page_number: Optional[int],
) -> UserReport:
    if not _is_valid_path_segment_name(report_key.value):
        raise ValueError("report_key is not a valid report type")

    url = BASE_ENDPOINT_URL + "/user_report/" + report_key.value
    params = {
        "page_size": page_size,
        "page_number": page_number,
        "report_interval": report_interval.value if report_interval else None,
    }
    response = await httpx_client.get(
        url,
        params=_format_params(params),
        headers=_get_async_headers(auth_hostname=auth_hostname, integration_api_key=integration_api_key)
    )

    if response.status_code == 401:
        raise ValueError("integration_api_key is incorrect")
    elif response.status_code == 429:
        raise RateLimitedException(response.text)
    elif response.status_code == 400:
        raise BadRequestException(response.json())

    response.raise_for_status()
    json_response = response.json()
    
    user_report_records = [
        UserReportRecord(
            id=report_record.get("id"),
            report_id=report_record.get("report_id"),
            user_id=report_record.get("user_id"),
            email=report_record.get("email"),
            username=report_record.get("username"),
            first_name=report_record.get("first_name"),
            last_name=report_record.get("last_name"),
            last_active_at=report_record.get("last_active_at"),
            user_created_at=report_record.get("user_created_at"),
            org_data=report_record.get("org_data"),
            extra_properties=report_record.get("extra_properties"),
        )
        for report_record in json_response.get("user_reports")
    ]
    
    return UserReport(
        user_reports=user_report_records,
        current_page=json_response.get("current_page"),
        page_size=json_response.get("page_size"),
        has_more_results=json_response.get("has_more_results"),
        total_count=json_response.get("total_count"),
        report_time=json_response.get("report_time"),
    )

def _fetch_org_report(
        auth_hostname,
        integration_api_key,
        report_key: OrgReportType,
        report_interval: Optional[OrgReportIntervalType],
        page_size: Optional[int],
        page_number: Optional[int],
    ) -> OrgReport:
    if not _is_valid_path_segment_name(report_key.value):
        raise ValueError("report_key is not a valid report type")

    url = BASE_ENDPOINT_URL + "/org_report/" + report_key.value
    params = {
        "page_size": page_size,
        "page_number": page_number,
        "report_interval": report_interval.value if report_interval else None,
    }
    response = requests.get(
        url,
        params=_format_params(params),
        auth=_ApiKeyAuth(integration_api_key),
        headers=_auth_hostname_header(auth_hostname),
    )

    if response.status_code == 401:
        raise ValueError("integration_api_key is incorrect")
    elif response.status_code == 429:
        raise RateLimitedException(response.text)
    elif response.status_code == 426:
        raise RuntimeError(
            "Cannot use organizations unless B2B support is enabled. Enable it in your PropelAuth "
            "dashboard."
        )
    elif response.status_code == 400:
        raise BadRequestException(response.json())
    elif not response.ok:
        raise RuntimeError("Unknown error when fetching org reports")

    json_response = response.json()
    
    org_report_records = [
        OrgReportRecord(
            id=report_record.get("id"),
            report_id=report_record.get("report_id"),
            org_id=report_record.get("org_id"),
            name=report_record.get("name"),
            num_users=report_record.get("num_users"),
            org_created_at=report_record.get("org_created_at"),
            extra_properties=report_record.get("extra_properties"),
        )
        for report_record in json_response.get("org_reports")
    ]
    
    return OrgReport(
        org_reports=org_report_records,
        current_page=json_response.get("current_page"),
        page_size=json_response.get("page_size"),
        has_more_results=json_response.get("has_more_results"),
        total_count=json_response.get("total_count"),
        report_time=json_response.get("report_time"),
    )

async def _fetch_org_report_async(
    httpx_client: httpx.AsyncClient,
    auth_hostname,
    integration_api_key,
    report_key: OrgReportType,
    report_interval: Optional[OrgReportIntervalType],
    page_size: Optional[int],
    page_number: Optional[int],
) -> OrgReport:
    if not _is_valid_path_segment_name(report_key.value):
        raise ValueError("report_key is not a valid report type")

    url = BASE_ENDPOINT_URL + "/org_report/" + report_key.value
    params = {
        "page_size": page_size,
        "page_number": page_number,
        "report_interval": report_interval.value if report_interval else None,
    }
    response = await httpx_client.get(
        url,
        params=_format_params(params),
        headers=_get_async_headers(auth_hostname=auth_hostname, integration_api_key=integration_api_key)
    )

    if response.status_code == 401:
        raise ValueError("integration_api_key is incorrect")
    elif response.status_code == 429:
        raise RateLimitedException(response.text)
    elif response.status_code == 426:
        raise RuntimeError(
            "Cannot use organizations unless B2B support is enabled. Enable it in your PropelAuth "
            "dashboard."
        )
    elif response.status_code == 400:
        raise BadRequestException(response.json())

    response.raise_for_status()
    json_response = response.json()
    
    org_report_records = [
        OrgReportRecord(
            id=report_record.get("id"),
            report_id=report_record.get("report_id"),
            org_id=report_record.get("org_id"),
            name=report_record.get("name"),
            num_users=report_record.get("num_users"),
            org_created_at=report_record.get("org_created_at"),
            extra_properties=report_record.get("extra_properties"),
        )
        for report_record in json_response.get("org_reports")
    ]
    
    return OrgReport(
        org_reports=org_report_records,
        current_page=json_response.get("current_page"),
        page_size=json_response.get("page_size"),
        has_more_results=json_response.get("has_more_results"),
        total_count=json_response.get("total_count"),
        report_time=json_response.get("report_time"),
    )

def _fetch_chart_metric_data(
    auth_hostname,
    integration_api_key,
    chart_metric: ChartMetric,
    cadence: Optional[ChartMetricCadence],
    start_date: Optional[date],
    end_date: Optional[date],
) -> ChartData:
    if not _is_valid_path_segment_name(chart_metric.value):
        raise ValueError("chart_metric is not a valid chart metric")

    url = BASE_ENDPOINT_URL + "/chart_metrics/" + chart_metric.value
    params = {
        "cadence": cadence.value if cadence else None,
        "start_date": start_date.isoformat() if start_date else None,
        "end_date": end_date.isoformat() if end_date else None,
    }
    response = requests.get(
        url,
        params=_format_params(params),
        auth=_ApiKeyAuth(integration_api_key),
        headers=_auth_hostname_header(auth_hostname),
    )

    if response.status_code == 401:
        raise ValueError("integration_api_key is incorrect")
    elif response.status_code == 429:
        raise RateLimitedException(response.text)
    elif response.status_code == 400:
        raise BadRequestException(response.json())
    elif not response.ok:
        raise RuntimeError("Unknown error when fetching chart metric data")

    json_response = response.json()
    metrics = [
        ChartDataPoint(
            date=data_point.get("date"),
            result=data_point.get("result"),
            cadence_completed=data_point.get("cadence_completed"),
        )
        for data_point in json_response.get("metrics", [])
    ]

    return ChartData(
        metrics=metrics,
        cadence=json_response.get("cadence"),
        chart_type=json_response.get("chart_type"),
    )

async def _fetch_chart_metric_data_async(
    httpx_client: httpx.AsyncClient,
    auth_hostname,
    integration_api_key,
    chart_metric: ChartMetric,
    cadence: Optional[ChartMetricCadence],
    start_date: Optional[date],
    end_date: Optional[date],
) -> ChartData:
    if not _is_valid_path_segment_name(chart_metric.value):
        raise ValueError("chart_metric is not a valid chart metric")

    url = BASE_ENDPOINT_URL + "/chart_metrics/" + chart_metric.value
    params = {
        "cadence": cadence.value if cadence else None,
        "start_date": start_date.isoformat() if start_date else None,
        "end_date": end_date.isoformat() if end_date else None,
    }
    response = await httpx_client.get(
        url,
        params=_format_params(params),
        headers=_get_async_headers(auth_hostname=auth_hostname, integration_api_key=integration_api_key)
    )

    if response.status_code == 401:
        raise ValueError("integration_api_key is incorrect")
    elif response.status_code == 429:
        raise RateLimitedException(response.text)
    elif response.status_code == 400:
        raise BadRequestException(response.json())

    response.raise_for_status()
    json_response = response.json()
    metrics = [
        ChartDataPoint(
            date=data_point.get("date"),
            result=data_point.get("result"),
            cadence_completed=data_point.get("cadence_completed"),
        )
        for data_point in json_response.get("metrics", [])
    ]

    return ChartData(
        metrics=metrics,
        cadence=json_response.get("cadence"),
        chart_type=json_response.get("chart_type"),
    )