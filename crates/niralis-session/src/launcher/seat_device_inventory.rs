//! Version-portable, generation-scoped device facts for logind seats.

use super::{LogindSeatDevice, LogindSeatDeviceClass, SeatDiscoveryGeneration, SeatSnapshotError};
use std::fs;
use std::path::Path;

const UDEV_DATABASE: &str = "/run/udev/data";

#[derive(Clone, Copy)]
struct DeviceRoot<'a> {
    class: LogindSeatDeviceClass,
    path: &'a Path,
}

pub(super) fn collect(
    seat: &str,
    generation: SeatDiscoveryGeneration,
) -> Result<Vec<LogindSeatDevice>, SeatSnapshotError> {
    let roots = [
        DeviceRoot {
            class: LogindSeatDeviceClass::Drm,
            path: Path::new("/sys/class/drm"),
        },
        DeviceRoot {
            class: LogindSeatDeviceClass::Input,
            path: Path::new("/sys/class/input"),
        },
        DeviceRoot {
            class: LogindSeatDeviceClass::Tty,
            path: Path::new("/sys/class/tty"),
        },
    ];
    collect_from(seat, generation, &roots, Path::new(UDEV_DATABASE))
}

fn collect_from(
    seat: &str,
    generation: SeatDiscoveryGeneration,
    roots: &[DeviceRoot<'_>],
    udev_database: &Path,
) -> Result<Vec<LogindSeatDevice>, SeatSnapshotError> {
    if seat.is_empty() {
        return Err(SeatSnapshotError::InvalidSeat);
    }
    let mut devices = Vec::new();
    for root in roots {
        let entries = match fs::read_dir(root.path) {
            Ok(entries) => entries,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(_) => return Err(SeatSnapshotError::Unavailable),
        };
        for entry in entries {
            let entry = entry.map_err(|_| SeatSnapshotError::Unavailable)?;
            let name = entry.file_name();
            let name = name.to_str().ok_or(SeatSnapshotError::InvalidSeat)?;
            if !is_endpoint(root.class, name) {
                continue;
            }
            let sysfs_path = entry.path();
            let (major, minor) = read_device_number(&sysfs_path)?;
            if assigned_seat(udev_database, major, minor)? != seat {
                continue;
            }
            devices.push(LogindSeatDevice {
                class: root.class,
                major,
                minor,
                sysfs_path: sysfs_path.to_string_lossy().into_owned(),
                seat: seat.to_owned(),
                generation,
            });
        }
    }
    devices.sort_by(|left, right| {
        (left.class, left.major, left.minor, &left.sysfs_path).cmp(&(
            right.class,
            right.major,
            right.minor,
            &right.sysfs_path,
        ))
    });
    Ok(devices)
}

fn is_endpoint(class: LogindSeatDeviceClass, name: &str) -> bool {
    let digits = |value: &str| !value.is_empty() && value.bytes().all(|byte| byte.is_ascii_digit());
    match class {
        LogindSeatDeviceClass::Drm => name.strip_prefix("card").is_some_and(digits),
        LogindSeatDeviceClass::Input => name.strip_prefix("event").is_some_and(digits),
        LogindSeatDeviceClass::Tty => name.strip_prefix("tty").is_some_and(digits),
    }
}

fn read_device_number(path: &Path) -> Result<(u32, u32), SeatSnapshotError> {
    let value = fs::read_to_string(path.join("dev")).map_err(|_| SeatSnapshotError::InvalidSeat)?;
    let (major, minor) = value
        .trim()
        .split_once(':')
        .ok_or(SeatSnapshotError::InvalidSeat)?;
    Ok((
        major.parse().map_err(|_| SeatSnapshotError::InvalidSeat)?,
        minor.parse().map_err(|_| SeatSnapshotError::InvalidSeat)?,
    ))
}

fn assigned_seat(
    udev_database: &Path,
    major: u32,
    minor: u32,
) -> Result<String, SeatSnapshotError> {
    let path = udev_database.join(format!("c{major}:{minor}"));
    let data = match fs::read_to_string(path) {
        Ok(data) => data,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok("seat0".to_owned()),
        Err(_) => return Err(SeatSnapshotError::Unavailable),
    };
    let seat = data
        .lines()
        .find_map(|line| line.strip_prefix("E:ID_SEAT="));
    match seat {
        None => Ok("seat0".to_owned()),
        Some(value) if valid_seat(value) => Ok(value.to_owned()),
        Some(_) => Err(SeatSnapshotError::InvalidSeat),
    }
}

fn valid_seat(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-')
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    fn endpoint(root: &Path, name: &str, dev: &str) {
        let path = root.join(name);
        fs::create_dir_all(&path).unwrap();
        fs::write(path.join("dev"), dev).unwrap();
    }

    #[test]
    fn collects_only_supported_endpoints_for_the_current_seat() {
        let directory = tempdir().unwrap();
        let drm = directory.path().join("drm");
        let input = directory.path().join("input");
        let tty = directory.path().join("tty");
        let database = directory.path().join("udev");
        for path in [&drm, &input, &tty, &database] {
            fs::create_dir_all(path).unwrap();
        }
        endpoint(&drm, "card0", "226:0\n");
        endpoint(&drm, "renderD128", "226:128\n");
        endpoint(&input, "event4", "13:68\n");
        endpoint(&input, "input4", "13:4\n");
        endpoint(&tty, "tty7", "4:7\n");
        fs::write(database.join("c13:68"), "E:ID_SEAT=seat1\n").unwrap();
        let roots = [
            DeviceRoot {
                class: LogindSeatDeviceClass::Drm,
                path: &drm,
            },
            DeviceRoot {
                class: LogindSeatDeviceClass::Input,
                path: &input,
            },
            DeviceRoot {
                class: LogindSeatDeviceClass::Tty,
                path: &tty,
            },
        ];

        let seat0 = collect_from("seat0", SeatDiscoveryGeneration(1), &roots, &database).unwrap();
        let seat1 = collect_from("seat1", SeatDiscoveryGeneration(1), &roots, &database).unwrap();

        assert_eq!(seat0.len(), 2);
        assert!(seat0
            .iter()
            .all(|device| device.class != LogindSeatDeviceClass::Input));
        assert_eq!(seat1.len(), 1);
        assert_eq!(seat1[0].class, LogindSeatDeviceClass::Input);
    }

    #[test]
    fn rejects_a_malformed_explicit_seat_assignment() {
        let directory = tempdir().unwrap();
        let tty = directory.path().join("tty");
        let database = directory.path().join("udev");
        fs::create_dir_all(&tty).unwrap();
        fs::create_dir_all(&database).unwrap();
        endpoint(&tty, "tty2", "4:2\n");
        fs::write(database.join("c4:2"), "E:ID_SEAT=seat 1\n").unwrap();
        let roots = [DeviceRoot {
            class: LogindSeatDeviceClass::Tty,
            path: &tty,
        }];

        assert_eq!(
            collect_from("seat0", SeatDiscoveryGeneration(1), &roots, &database),
            Err(SeatSnapshotError::InvalidSeat)
        );
    }
}
